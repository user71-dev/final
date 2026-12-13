# KAZUAR V3 LOADER — GIẢI THÍCH CHI TIẾT CHO NGƯỜI MỚI

> **Tài liệu này giải thích toàn bộ cơ chế của Kazuar v3 Loader theo cách đơn giản nhất**
> **có thể, dành cho người chưa có nền tảng về low-level programming.**
>
> Nguồn gốc: Bài viết của Dominik Reichel (r136a1.dev)
> POC của tác giả: https://github.com/TheEnergyStory/

---

## MỤC LỤC

1. [Bức tranh toàn cảnh — Chuỗi tấn công là gì?](#1-bức-tranh-toàn-cảnh)
2. [Stage 0: VBScript — "Người đưa thư"](#2-stage-0-vbscript)
3. [Stage 1: Native Loader — "Kẻ đột nhập"](#3-stage-1-native-loader)
4. [COM Abuse — "Mượn tay người khác làm việc bẩn"](#4-com-abuse)
5. [Evasion Techniques — "Nghệ thuật tàng hình"](#5-evasion-techniques)
6. [Stage 2: .NET COM Assembly — "Cầu nối"](#6-stage-2-net-com-assembly)
7. [Stage 3: Kazuar Payloads — "Vũ khí chính"](#7-stage-3-kazuar-payloads)
8. [POC của tác giả](#8-poc-của-tác-giả)
9. [Tổng kết và sơ đồ](#9-tổng-kết)

---

## 1. BỨC TRANH TOÀN CẢNH

### Kazuar v3 là gì?

Hãy tưởng tượng bạn là tên trộm. Bạn không thể chỉ đơn giản là phá cửa và chạy vào nhà —
camera an ninh, báo động, hàng xóm sẽ phát hiện ngay. Thay vào đó, bạn cần:

1. **Người bên trong** mở cửa cho (VBScript)
2. **Người đóng giả nhân viên HP** đi vào tòa nhà (DLL Sideloading)
3. **Làm cho camera nhìn nhầm hướng** (Evasion — tắt ETW/AMSI)
4. **Nhờ người khác làm việc hộ** (COM Abuse — dùng wmiprvse, explorer, dllhost)
5. **Vận chuyển hàng hóa** qua cửa sau đã chuẩn bị sẵn (C2 qua WordPress)

Kazuar v3 Loader làm đúng tất cả những điều trên, trong thế giới số.

### Sơ đồ tổng quan

```
 Nạn nhân chạy VBScript
       |
       v
 [Stage 0] 8RWRLT.vbs (VBScript)
       |  - Tạo thư mục giả HP
       |  - Tải 5 file từ C2 server
       |  - Tạo persistence (tự khởi động)
       v
 [Stage 1] hpbprndi.exe → load hpbprndiLOC.dll (Native Loader)
       |  - Freeze tất cả thread khác
       |  - Bypass ETW và AMSI (patchless!)
       |  - Hook LoadLibrary return address
       |  - Dùng COM để làm mọi thứ gián tiếp
       v
 [Stage 2] dllhost.exe → jtjdypzmb.yqg (.NET COM Assembly)
       |  - Bypass ETW/AMSI lần 2
       |  - Giải mã 3 payload bằng AES
       |  - Load vào bộ nhớ (không ghi file)
       v
 [Stage 3] KERNEL + WORKER + BRIDGE (trong bộ nhớ)
       |  - KERNEL: điều phối, keylog, cấu hình
       |  - WORKER: theo dõi antivirus
       |  - BRIDGE: liên lạc với C2
       v
 [C2] WordPress bị hack ← Hacker điều khiển từ xa
```

---

## 2. STAGE 0: VBSCRIPT — "NGƯỜI ĐƯA THƯ"

### VBScript là gì?

VBScript là ngôn ngữ script có sẵn trên mọi máy Windows (từ Windows 98!).
Nó có thể chạy trực tiếp mà không cần cài đặt gì thêm.
Giống như việc bạn có thể mở Notepad trên bất kỳ máy Windows nào —
VBScript cũng "có sẵn" như vậy.

### Nó làm gì?

**Bước 1: Tạo thư mục giả mạo HP**

```
%LOCALAPPDATA%\Programs\HP\Printer\Driver
```

Tại sao lại giả mạo HP? Vì khi người dùng hoặc IT admin nhìn vào,
họ sẽ nghĩ: "À, đây là driver máy in HP, bình thường." và bỏ qua.

**Bước 2: Tải 5 file từ server hacker**

Script dùng 2 công cụ có sẵn của Windows:
- `WinHttp.WinHttpRequest.5.1` — để tải file (giống như trình duyệt)
- `ADODB.Stream` — để ghi file ra ổ cứng (ghi kiểu binary)

Tại sao không dùng cách thường (như `wget` hay `curl`)?
Vì ADODB.Stream là COM object — một số phần mềm bảo mật không giám sát nó.

5 file được tải về:

| File | Là gì? |
|------|--------|
| `hpbprndi.exe` | File HP **thật**, có chữ ký số hợp lệ |
| `hpbprndiLOC.dll` | File **độc hại**, giả làm DLL ngôn ngữ của HP |
| `jayb.dadk` | Payload KERNEL (đã mã hóa) |
| `kgjlj.sil` | Payload WORKER (đã mã hóa) |
| `pkrfsu.ldy` | Payload BRIDGE (đã mã hóa) |

**Bước 3: Tự động chạy mỗi lần bật máy**

Ghi vào Registry:
```
HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
Tên: "Hewlett Packard Drivers"
Giá trị: đường dẫn đến hpbprndi.exe
```

Mỗi lần bạn đăng nhập Windows → Windows tự động chạy `hpbprndi.exe`
→ kích hoạt malware.

**Bước 4: Thu thập thông tin máy**

Script thu thập: tên máy, tên user, domain, danh sách các chương trình đang chạy...
Gửi về server hacker qua HTTPS.

### Vì sao VBScript hiệu quả?

- Có sẵn trên MỌI máy Windows (không cần cài đặt)
- Không bị đánh dấu là "nguy hiểm" như .exe
- Có thể gọi trực tiếp COM objects (nền tảng cho toàn bộ chuỗi tấn công)

---

## 3. STAGE 1: NATIVE LOADER — "KẺ ĐỘT NHẬP"

### 3.1 DLL Sideloading — Gì?

**Vấn đề cần hiểu trước**: Khi một chương trình `.exe` cần dùng chức năng từ file `.dll`,
nó "tìm" file DLL theo thứ tự:

1. Thư mục chứa file .exe ← **TÌM Ở ĐÂY TRƯỚC**
2. Thư mục System32
3. Thư mục Windows
4. Các thư mục trong PATH

**Chiêu trò**: Hacker đặt file DLL độc hại **cùng tên** với DLL mà chương trình HP cần,
trong **cùng thư mục** với file .exe HP.

```
Thư mục Driver/
  ├── hpbprndi.exe      ← File HP THẬT (có chữ ký số)
  └── hpbprndiLOC.dll   ← File ĐỘC HẠI (giả làm DLL ngôn ngữ)
```

Khi `hpbprndi.exe` chạy → nó tự động tìm `hpbprndiLOC.dll` → load file độc hại.

**Tại sao hiệu quả?**
- File .exe có CHỮ KÝ SỐ của HP → phần mềm bảo mật tin tưởng
- Việc load DLL là hành vi BÌNH THƯỜNG của MFC applications
- Tên DLL tuân theo quy tắc chuẩn (`*LOC.dll` = satellite DLL cho ngôn ngữ)

### 3.2 Obfuscation — Làm rối code

Khi nhà phân tích mở file DLL trong IDA Pro để đọc code, họ sẽ gặp:

#### a) Fake API calls (Gọi API giả)

```c
// Code thực tế trong loader:
result = GetSystemMetrics(0);     // Gọi API Windows thật
// ... nhưng KHÔNG BAO GIỜ dùng kết quả!
```

Mục đích: Làm cho công cụ phân tích nghĩ rằng API này quan trọng,
mất thời gian điều tra.

#### b) Junk code (Code rác)

```c
if (some_variable > 12345) {    // Điều kiện LUÔN ĐÚNG hoặc LUÔN SAI
    for (int i = 0; i < 100; i++) {
        x = x * 3 + 7;         // Tính toán VÔ NGHĨA
    }
}
```

Code này chạy nhưng KHÔNG LÀM GÌ. Nó chỉ để làm cho file lớn hơn,
khó đọc hơn, và mất nhiều thời gian phân tích hơn.

#### c) Mã hóa chuỗi XOR

Mọi tên API (như "CreateFile", "WriteFile"...) đều bị mã hóa.
Thay vì viết:
```c
GetProcAddress(module, "AmsiScanBuffer");
```

Malware viết:
```c
char encrypted[] = {0x12, 0x9A, 0x3F, ...};  // "AmsiScanBuffer" đã mã hóa
decrypt(encrypted, key);                        // Giải mã tại runtime
GetProcAddress(module, encrypted);              // Rồi mới dùng
```

→ Khi antivirus quét file, nó KHÔNG THẤY tên "AmsiScanBuffer" đâu cả.
Chỉ khi code chạy thì tên mới xuất hiện.

#### d) Nested callbacks — Nhảy lung tung

Thay vì gọi code A → B → C theo thứ tự bình thường:

```
DllMain gọi EnumWindows(callback_A)
  callback_A gọi EnumSystemCodePagesW(callback_B)
    callback_B gọi EnumResourceTypesW(callback_C)
      callback_C gọi EnumDesktopsW(callback_D)
        callback_D → code thật sự
```

Code nhảy qua nhiều tầng callback, làm cho công cụ phân tích
không thể vẽ được "bản đồ" đúng của luồng thực thi.

### 3.3 Thread Suspension — Đóng băng mọi thứ

**Giải thích đơn giản**:

Một chương trình có thể chạy nhiều "luồng" (thread) cùng lúc —
giống như nhiều người làm việc song song.

Malware **tạm dừng TẤT CẢ các thread khác** trong chương trình,
chỉ để thread của mình chạy.

Tại sao? Vì:
- Nếu có thread nào của phần mềm bảo mật đang giám sát → nó bị dừng
- Không ai cản trở khi malware thay đổi bộ nhớ và đăng ký

**Cách làm**:

```
1. Liệt kê tất cả thread trong process (CreateToolhelp32Snapshot)
2. Với mỗi thread (trừ thread hiện tại):
   → Mở thread (OpenThread)
   → Tạm dừng nó (SuspendThread)
```

### 3.4 Control Flow Redirection — Chiêu trò thông minh nhất

**Đây là kỹ thuật sáng tạo nhất của Kazuar v3.**

> POC của tác giả: https://github.com/TheEnergyStory/LoadLibraryControlFlowRedirection

**Giải thích đơn giản bằng ví dụ đời thực:**

Tưởng tượng bạn gọi điện pizza:
1. Bạn gọi → nhà hàng (LoadLibraryA)
2. Nhà hàng chuyển cho bếp (LoadLibraryExA)
3. Bếp làm xong pizza (LoadLibraryExW)
4. Pizza được trả về cho bạn qua nhà hàng

**Chiêu trò**: Hacker chen vào bước 4 — khi pizza "trả về" qua nhà hàng,
nó không trả cho bạn mà **rẽ vào phòng khác** (code độc hại) trước,
rồi mới trả cho bạn bình thường.

**Chi tiết kỹ thuật:**

```
Stack khi LoadLibraryExW đang chạy:

[LoadLibraryExW]  ← Đang chạy
[LoadLibraryExA]  ← Sẽ return về đây
[LoadLibraryA]    ← Sẽ return về đây
[DllMain]         ← Sẽ return về đây

Hacker:
1. Tìm vị trí "return address" của LoadLibraryExA trên stack
2. Lưu byte gốc tại vị trí đó
3. Ghi đè bằng lệnh CALL đến code độc hại
4. Khi LoadLibraryExW xong → return → nhảy vào code độc hại
5. Code độc hại chạy xong → khôi phục byte gốc → mọi thứ bình thường
```

**Tại sao khó phát hiện?**
Vì sau khi hook chạy xong, nó **TỰ DỌN DẸP** — khôi phục byte gốc.
Nếu bạn kiểm tra bộ nhớ sau đó, mọi thứ trông bình thường.
Không có dấu vết nào còn lại.

---

## 4. COM ABUSE — "MƯỢN TAY NGƯỜI KHÁC LÀM VIỆC BẨN"

### COM là gì? (Giải thích siêu đơn giản)

COM (Component Object Model) giống như **dịch vụ giao hàng**.

- Bạn muốn gửi thư → bạn đến bưu điện (COM object "Mail")
- Bạn muốn đọc Excel → bạn gọi Excel COM object
- Bạn muốn ghi file → bạn dùng ADODB.Stream

Mỗi "dịch vụ" có một **mã số duy nhất** gọi là CLSID (giống số CMND).
Windows tìm CLSID trong Registry để biết load chương trình nào.

**Thứ tự tìm kiếm**:
1. HKCU (registry của USER) ← **TÌM TRƯỚC**
2. HKLM/HKCR (registry của MÁY) ← Tìm sau

### Kazuar lạm dụng COM như thế nào?

#### Bước 1: "Nhân bản" ADODB.Stream

Malware **copy** đăng ký COM của ADODB.Stream từ HKCR (máy) sang HKCU (user).

Tại sao? Vì EDR (phần mềm bảo mật) thường giám sát HKCR/HKLM (toàn máy).
HKCU ít bị giám sát hơn. Và vì Windows tìm HKCU trước, bản copy ADODB.Stream
sẽ được dùng thay vì bản gốc.

#### Bước 2: Dùng WMI để ghi Registry

**Vấn đề**: Nếu malware trực tiếp ghi Registry, EDR sẽ ghi nhận:
```
Process: malware.dll → ghi Registry → CẢNH BÁO!
```

**Giải pháp**: Dùng WMI (Windows Management Instrumentation):

```
Malware → gọi WMI → wmiprvse.exe ghi Registry
```

Khi EDR kiểm tra log:
```
Process: wmiprvse.exe → ghi Registry → "À, đây là Windows WMI, bình thường."
```

WMI là công cụ quản lý hệ thống của Windows, nên hành vi của `wmiprvse.exe`
ghi Registry là **hoàn toàn bình thường** trong mắt EDR.

#### Bước 3: Tạo folder bằng explorer.exe

Thay vì tự tạo folder (sẽ bị EDR ghi nhận), malware:

```
Malware → gọi CLSID_ShellWindows → explorer.exe tạo folder
```

EDR thấy: `explorer.exe` tạo folder → **bình thường 100%**.

#### Bước 4: Ghi file bằng ADODB.Stream

Thay vì dùng `CreateFile` / `WriteFile` (bị EDR hook):

```
Malware → tạo ADODB.Stream → Open → Write → SaveToFile → Close
```

ADODB.Stream là COM object, không đi qua các API file thông thường
mà EDR đang giám sát.

#### Bước 5: Đăng ký COM class cho .NET assembly

Malware tạo 3 CLSID entries trong Registry, trỏ đến:
- `mscoree.dll` — file CLR runtime (trình chạy .NET) của WINDOWS
- `jtjdypzmb.yqg` — file .NET assembly ĐỘC HẠI

Khi Windows load COM object này → `mscoree.dll` load file .NET độc hại
→ chạy trong `dllhost.exe` (COM surrogate).

#### Bước 6: Kích hoạt — Mọi thứ chạy trong dllhost.exe

```
CoCreateInstance(CLSID)
  → Windows tìm Registry
  → Thấy InprocServer32 = mscoree.dll
  → mscoree.dll khởi động CLR (.NET runtime)
  → CLR load jtjdypzmb.yqg
  → Code độc hại chạy trong dllhost.exe
```

**Kết quả tổng hợp — Attribution Misdirection:**

| Việc làm          | Ai làm (theo EDR) | Thật ra ai làm |
|-------------------|-------------------|----------------|
| Ghi Registry      | wmiprvse.exe      | Malware (qua WMI) |
| Tạo folder        | explorer.exe      | Malware (qua Shell COM) |
| Ghi file          | (không thấy)      | Malware (qua ADODB.Stream) |
| Chạy .NET payload | dllhost.exe       | Malware (qua COM surrogate) |

→ Không có tiến trình nào "đáng ngờ" trong mắt EDR!

> POC tạo folder qua COM Shell:
> https://github.com/TheEnergyStory/ShellWindowComFolderCreate

---

## 5. EVASION TECHNIQUES — "NGHỆ THUẬT TÀNG HÌNH"

### 5.1 ETW là gì? Tại sao cần tắt?

**ETW (Event Tracing for Windows)** giống như **hệ thống camera an ninh** của Windows.

Mọi hoạt động quan trọng đều được ghi lại:
- Load DLL → ghi
- Tạo process → ghi
- Kết nối mạng → ghi
- Ghi Registry → ghi

**EDR (phần mềm bảo mật doanh nghiệp) đọc ETW để phát hiện hành vi đáng ngờ.**

Nếu tắt ETW → EDR bị "mù" → không thấy malware làm gì.

### 5.2 AMSI là gì? Tại sao cần tắt?

**AMSI (Antimalware Scan Interface)** giống như **máy quét an ninh ở sân bay**.

Trước khi code .NET hoặc PowerShell chạy, Windows gửi code đó đến antivirus để quét.
Nếu "sạch" → cho chạy. Nếu "độc" → chặn.

Nếu tắt AMSI → antivirus không được gửi code để quét
→ code độc hại chạy thoải mái.

### 5.3 Cách bypass truyền thống (Patch-based) và vấn đề

**Cách cũ**: Ghi đè (patch) đầu hàm `AmsiScanBuffer` bằng lệnh `RET` (return ngay).

```
Trước khi patch:
  AmsiScanBuffer:
    push rbp          ← Lệnh gốc
    mov rbp, rsp
    ...               ← Logic quét

Sau khi patch:
  AmsiScanBuffer:
    ret                ← Return ngay, KHÔNG quét gì cả
    mov rbp, rsp       ← Không bao giờ chạy đến đây
    ...
```

**Vấn đề**: EDR hiện đại so sánh bộ nhớ với file trên đĩa.
Thấy không khớp → **CẢNH BÁO!**

### 5.4 Patchless bypass của Kazuar v3 — Dùng Hardware Breakpoints

> POC: https://github.com/TheEnergyStory/PatchlessEtwAndAmsiBypass

**Đây là phần phức tạp nhất, tôi sẽ giải thích từng khái niệm:**

#### Hardware Breakpoint là gì?

CPU (bộ xử lý) có các **thanh ghi đặc biệt** gọi là Debug Registers (Dr0-Dr7):

```
Dr0: Địa chỉ breakpoint 1
Dr1: Địa chỉ breakpoint 2
Dr2: Địa chỉ breakpoint 3
Dr3: Địa chỉ breakpoint 4
Dr6: Status (breakpoint nào đã kích hoạt)
Dr7: Điều khiển (bật/tắt từng breakpoint)
```

Khi CPU đang thực thi code, nếu địa chỉ hiện tại **TRÙNG** với địa chỉ
trong Dr0-Dr3 → CPU tự động **DỪNG LẠI** và tạo exception.

**ĐIỂM QUAN TRỌNG**: Hardware breakpoint **KHÔNG sửa đổi code trong bộ nhớ**.
CPU tự dừng khi gặp địa chỉ đó. Code vẫn nguyên vẹn.

#### VEH (Vectored Exception Handler) là gì?

Khi exception xảy ra (ví dụ hardware breakpoint triggered),
Windows gọi các **handler** để xử lý.

VEH là cơ chế đăng ký handler chạy **TRƯỚC** tất cả các handler khác.

```
Exception xảy ra
  → VEH handler chạy TRƯỚC
  → SEH handlers chạy sau
  → Windows default handler chạy cuối
```

#### NtContinue là gì?

Là hàm kernel (cấp thấp nhất) để **áp dụng trạng thái CPU** và tiếp tục thực thi.
"Trạng thái CPU" (CONTEXT) gồm tất cả register: RAX, RBX, RIP, Dr0-Dr7...

Tại sao không dùng `SetThreadContext`?
Vì EDR thường **hook** `SetThreadContext` (giám sát nó).
`NtContinue` ít bị giám sát hơn.

#### Quy trình bypass 8 bước

```
Bước 1: Đăng ký VEH handler
  → "Khi có exception, gọi hàm X của tôi trước"

Bước 2: Tìm địa chỉ 2 hàm cần bypass
  → NtTraceControl (hàm nội bộ của ETW)
  → AmsiScanBuffer (hàm quét AMSI)

Bước 3: Chụp trạng thái CPU hiện tại
  → GetThreadContext → lấy toàn bộ register

Bước 4: Đặt hardware breakpoints
  → Dr0 = địa chỉ NtTraceControl
  → Dr1 = địa chỉ AmsiScanBuffer
  → Dr7 = bật cả 2 breakpoint ở chế độ EXECUTE

Bước 5: Áp dụng bằng NtContinue
  → Thay đổi có hiệu lực ngay lập tức

--- Khi code gọi NtTraceControl (ETW logging) ---

Bước 6a: CPU gặp địa chỉ trong Dr0 → DỪNG → tạo exception
  → VEH handler chạy
  → Handler đặt RIP (con trỏ lệnh) = return address
  → NtTraceControl CHƯA BAO GIỜ THỰC SỰ CHẠY
  → ETW không ghi gì cả

--- Khi code gọi AmsiScanBuffer (quét antivirus) ---

Bước 6b: CPU gặp địa chỉ trong Dr1 → DỪNG → tạo exception
  → VEH handler chạy
  → Handler tìm con trỏ AMSI_RESULT trên stack
  → Ghi đè giá trị = AMSI_RESULT_CLEAN (0 = sạch)
  → Đặt RAX = S_OK (0 = thành công)
  → Đặt RIP = return address
  → AmsiScanBuffer CHƯA BAO GIỜ THỰC SỰ CHẠY
  → Antivirus nhận được kết quả "code sạch, cho chạy"
```

#### Tại sao phương pháp này "vô hình"?

```
So sánh:

Patch-based (cũ):
  - Sửa code trong bộ nhớ           → EDR phát hiện
  - Byte không khớp với file gốc    → CẢNH BÁO
  - Ảnh hưởng mọi thread            → Dễ phát hiện

Patchless (Kazuar v3):
  - KHÔNG sửa code trong bộ nhớ     → EDR không thấy gì
  - Byte vẫn khớp với file gốc      → Không cảnh báo
  - Chỉ ảnh hưởng thread hiện tại   → Khó phát hiện
  - Debug register ít bị giám sát   → Hầu hết EDR bỏ qua
```

---

## 6. STAGE 2: .NET COM ASSEMBLY — "CẦU NỐI"

### 6.1 CLR Bridging — Thế giới Native gặp thế giới .NET

**Vấn đề**: Stage 1 là code C/C++ (native). Stage 3 là code C#/.NET (managed).
Hai thế giới này "nói ngôn ngữ khác nhau".

**Giải pháp**: COM đóng vai trò "phiên dịch viên":

```
Code C/C++ (native)
  → Gọi COM interface
  → CLR (Common Language Runtime) dịch
  → Code C#/.NET chạy
```

CLR tạo một "lớp bọc" gọi là **COM Callable Wrapper (CCW)**
để code native có thể gọi code .NET như gọi COM bình thường.

### 6.2 Pipeline giải mã — Chi tiết cho người mới

Method `EeseOleAscaUtcent` nhận:
- `byte[]` payload đã mã hóa
- `string` seed = "2337973361"
- 3 `bool` flags (user/domain/machine binding — tất cả OFF trong mẫu này)

**Pipeline:**

```
Bước 1: Tạo seed
  seed = "2337973361"
  (Nếu flags bật: seed = domain + machine + user + "2337973361")

Bước 2: Tính Key và IV
  Key = SHA256("2337973361") → 32 bytes (cho AES-256)
  IV  = MD5("2337973361")   → 16 bytes (cho AES block)

Bước 3: Giải mã AES-256-CBC
  plaintext_padded = AES_CBC_Decrypt(payload, Key, IV)

Bước 4: Bỏ padding ISO10126
  byte cuối cho biết cần bỏ bao nhiêu byte

Bước 5: Giải nén (Raw Inflate)
  plaintext = zlib.decompress(plaintext_padded)
  → Kết quả là file .NET assembly (PE file bắt đầu bằng "MZ")
```

**Ví dụ cụ thể:**

```python
import hashlib
from Crypto.Cipher import AES
import zlib

seed = "2337973361"
key = hashlib.sha256(seed.encode()).digest()   # 32 bytes
iv  = hashlib.md5(seed.encode()).digest()       # 16 bytes

# Key (hex): 7e16afd5e98f0730a149a7309e9fe9d648755bf3072e827b853d4d00a58664d9
# IV  (hex): ddc934ac57ebeeae25c6d1a195d5da12

cipher = AES.new(key, AES.MODE_CBC, iv)
decrypted = cipher.decrypt(encrypted_payload)

# Bỏ ISO10126 padding
pad_len = decrypted[-1]
decrypted = decrypted[:-pad_len]

# Raw inflate
result = zlib.decompress(decrypted, -15)
# result bắt đầu bằng b"MZ" → file PE hợp lệ
```

### 6.3 Bypass ETW/AMSI lần 2

**Tại sao cần bypass LẦN NỮA?**

Stage 2 chạy trong `dllhost.exe` — một **tiến trình MỚI**.
Hardware breakpoints (Dr0-Dr7) là **per-thread**, không được kế thừa
qua tiến trình mới.

→ Bypass từ Stage 1 KHÔNG còn hiệu lực → cần setup lại.

Lần này dùng C# (thay vì C/C++):
```csharp
// Lấy địa chỉ hàm cần bypass
var ntTraceControl = GetProcAddress(ntdll, "NtTraceControl");
var amsiScanBuffer = GetProcAddress(amsi, "AmsiScanBuffer");

// Chuyển thành delegate để gọi từ C#
var func = GetDelegateForFunctionPointer(ntTraceControl, typeof(NtTraceControlDelegate));

// Đặt hardware breakpoints giống Stage 1
// ...
```

---

## 7. STAGE 3: KAZUAR PAYLOADS — "VŨ KHÍ CHÍNH"

### 3 Module

```
┌──────────────────────────────────────────────────────┐
│                    KERNEL                             │
│  (TyntGextctidv.exe)                                 │
│  - Điều phối chính: nhận lệnh từ C2                  │
│  - Keylogging: ghi lại phím bấm                      │
│  - Quản lý cấu hình và task                          │
│  - Agent label: AGN-RR-01                            │
│  - Data dir: C:\ProgramData\WindowsGraphicalDevice   │
└──────────────┬───────────────────┬───────────────────┘
               │                   │
    ┌──────────▼──────────┐  ┌────▼──────────────────┐
    │      WORKER          │  │       BRIDGE           │
    │ (SthtbMexprVacu.exe) │  │ (CokeCefshsVeit.exe)  │
    │                      │  │                        │
    │ Theo dõi antivirus:  │  │ Liên lạc C2:           │
    │ - Kaspersky (avp)    │  │ - HTTP / WebSocket     │
    │ - Symantec (ccSvcH)  │  │ - WordPress bị hack:  │
    │ - Dr.Web (dwengine)  │  │   originalapk.com     │
    │ - Defender (MsMpEng) │  │   northernfruit.com   │
    │                      │  │   arianeconseil.online │
    │ Điều chỉnh hành vi   │  │                        │
    │ theo AV đang chạy    │  │ Exfiltration data      │
    └──────────────────────┘  └────────────────────────┘
```

### C2 qua WordPress bị hack

Hacker không tự dựng server của mình làm C2 (dễ bị chặn).
Họ **hack các trang WordPress hợp pháp** rồi cài "cửa sau" trong đó.

```
Nạn nhân → HTTPS → WordPress (trang web bình thường)
                      └→ /wp-content/plugins/loginizer/styles/  ← Backdoor ẩn
                                                                     |
                                                           Hacker đọc lệnh ở đây
```

Tại sao hiệu quả:
- Domain là trang web **hợp pháp** → không nằm trong blacklist
- Traffic HTTPS → nội dung bị mã hóa → không bị đọc
- Đường dẫn `/wp-content/plugins/` là **chuẩn WordPress** → không nghi ngờ
- Nếu bị phát hiện → chỉ cần chuyển sang trang WordPress khác

---

## 8. POC CỦA TÁC GIẢ

Tác giả Dominik Reichel đã public 3 POC trên GitHub:

### 8.1 LoadLibraryControlFlowRedirection

**Link**: https://github.com/TheEnergyStory/LoadLibraryControlFlowRedirection

**Là gì**: Demo kỹ thuật hook return address của LoadLibrary
để chạy code tùy ý sau khi DLL load xong.

**Liên quan đến Kazuar**: Đây là cách Stage 1 chạy code độc hại
sau khi hpbprndi.exe load xong DLL.

### 8.2 PatchlessEtwAndAmsiBypass

**Link**: https://github.com/TheEnergyStory/PatchlessEtwAndAmsiBypass

**Là gì**: Demo bypass ETW và AMSI bằng hardware breakpoints (Dr0/Dr1/Dr7)
+ VEH handler + NtContinue.

**Liên quan đến Kazuar**: Đây là cách Stage 1 và Stage 2 tắt
hệ thống giám sát của Windows mà KHÔNG sửa đổi code trong bộ nhớ.

### 8.3 ShellWindowComFolderCreate

**Link**: https://github.com/TheEnergyStory/ShellWindowComFolderCreate

**Là gì**: Demo tạo folder thông qua COM Shell (CLSID_ShellWindows),
việc tạo folder được thực hiện bởi explorer.exe thay vì process độc hại.

**Liên quan đến Kazuar**: Đây là cách Stage 1 tạo folder
mà EDR chỉ thấy explorer.exe làm, không thấy malware.

---

## 9. TỔNG KẾT

### Toàn bộ chuỗi tấn công trong 1 hình

```
                     NGƯỜI DÙNG
                        |
                   Chạy VBScript
                        |
                        v
    ┌───────────────────────────────────────┐
    │  VBScript (8RWRLT.vbs)                │
    │  1. Tạo folder giả HP                 │
    │  2. Tải 5 file từ C2                  │
    │  3. Đăng ký Run key (persistence)     │
    │  4. Thu thập thông tin máy             │
    └───────────────────┬───────────────────┘
                        │ Khởi động lại
                        v
    ┌───────────────────────────────────────┐
    │  hpbprndi.exe (HP signed)             │
    │  → Sideload hpbprndiLOC.dll           │
    └───────────────────┬───────────────────┘
                        │
                        v
    ┌───────────────────────────────────────┐
    │  NATIVE LOADER (hpbprndiLOC.dll)      │
    │  1. Freeze tất cả thread khác         │
    │  2. Hook LoadLibrary return address   │
    │  3. Bypass ETW (Dr0 + VEH)           │
    │  4. Bypass AMSI (Dr1 + VEH)          │
    │  5. COM: ghi Registry qua wmiprvse   │
    │  6. COM: tạo folder qua explorer     │
    │  7. COM: ghi file qua ADODB.Stream   │
    │  8. Đăng ký .NET assembly làm COM    │
    │  9. CoCreateInstance → dllhost.exe   │
    └───────────────────┬───────────────────┘
                        │
                        v
    ┌───────────────────────────────────────┐
    │  dllhost.exe (COM surrogate)          │
    │  → Load .NET assembly (jtjdypzmb.yqg) │
    │  1. Bypass ETW/AMSI lần 2            │
    │  2. Giải mã payload (AES-256-CBC)    │
    │  3. Load 3 module vào bộ nhớ         │
    └───────┬───────────┬───────────┬───────┘
            │           │           │
            v           v           v
    ┌───────────┐ ┌──────────┐ ┌──────────┐
    │  KERNEL   │ │  WORKER  │ │  BRIDGE  │
    │ Điều phối │ │ Theo dõi │ │ C2 comms │
    │ Keylog    │ │ AV prods │ │ Exfil    │
    └───────────┘ └──────────┘ └──────────┘
                                    │
                                    v
                        ┌──────────────────┐
                        │ WordPress bị hack │
                        │ (C2 servers)      │
                        └──────────────────┘
```

### 4 nhóm kỹ thuật Evasion chính

| Nhóm | Kỹ thuật | Mục đích |
|------|----------|----------|
| **Anti-Analysis** | XOR strings, fake API, junk code, nested callbacks, .NET obfuscation | Làm chậm nhà phân tích |
| **Defense Evasion** | Patchless ETW/AMSI, AES encryption, host binding, thread suspension | Vô hiệu hóa phần mềm bảo mật |
| **Attribution Misdirection** | DLL sideloading, WMI registry, COM Shell folder, COM surrogate, ADODB.Stream | Đẩy hành vi sang process hợp pháp |
| **Stealth C2** | WordPress C2, HTTPS, Let's Encrypt fake cert, Run key giả HP | Che giấu giao tiếp và duy trì |

### MITRE ATT&CK chính

| ID | Kỹ thuật | Ở đâu trong Kazuar |
|----|----------|-------------------|
| T1059.005 | Visual Basic | VBScript ban đầu |
| T1574.002 | DLL Side-Loading | hpbprndiLOC.dll |
| T1547.001 | Registry Run Keys | "Hewlett Packard Drivers" |
| T1562.001 | Disable Security Tools | Patchless ETW/AMSI bypass |
| T1218.003 | COM Abuse | wmiprvse, explorer, dllhost |
| T1071.001 | Web Protocols | HTTPS qua WordPress C2 |
| T1140 | Deobfuscate/Decode | AES-CBC + zlib |

---

## MẪU MALWARE VÀ DOWNLOAD

- **Bài viết gốc**: https://r136a1.dev/2026/01/14/command-and-evade-turlas-kazuar-v3-loader/
- **Tác giả GitHub**: https://github.com/TheEnergyStory/
- **Mẫu malware** (password: `kazuar_infected`):
  https://r136a1.dev/assets/downloads/posts/command-and-evade-turlas-kazuar-v3-loader/turla_kazuar_v3_loader.zip

> ⚠ CẢNH BÁO: File ZIP chứa malware THẬT. Chỉ mở trong máy ảo cô lập (sandbox).
