# KAZUAR V3 LOADER — GIAI THICH CHI TIET CHO NGUOI MOI

> **Tai lieu nay giai thich toan bo co che cua Kazuar v3 Loader theo cach don gian nhat**
> **co the, danh cho nguoi chua co nen tang ve low-level programming.**
>
> Nguon goc: Bai viet cua Dominik Reichel (r136a1.dev)
> POC cua tac gia: https://github.com/TheEnergyStory/

---

## MUC LUC

1. [Buc tranh toan canh — Chuoi tan cong la gi?](#1-buc-tranh-toan-canh)
2. [Stage 0: VBScript — "Nguoi dua thu"](#2-stage-0-vbscript)
3. [Stage 1: Native Loader — "Ke dot nhap"](#3-stage-1-native-loader)
4. [COM Abuse — "Muon tay nguoi khac lam viec ban"](#4-com-abuse)
5. [Evasion Techniques — "Nghe thuat tang hinh"](#5-evasion-techniques)
6. [Stage 2: .NET COM Assembly — "Cau noi"](#6-stage-2-net-com-assembly)
7. [Stage 3: Kazuar Payloads — "Vu khi chinh"](#7-stage-3-kazuar-payloads)
8. [POC cua tac gia](#8-poc-cua-tac-gia)
9. [Tong ket va so do](#9-tong-ket)

---

## 1. BUC TRANH TOAN CANH

### Kazuar v3 la gi?

Hay tuong tuong ban la ten trom. Ban khong the chi don gian la pha cua va chay vao nha —
camera an ninh, bao dong, hang xom se phat hien ngay. Thay vao do, ban can:

1. **Nguoi ben trong** mo cua cho (VBScript)
2. **Nguoi dong gia nhan vien HP** di vao toa nha (DLL Sideloading)
3. **Lam cho camera nhin nham huong** (Evasion — tat ETW/AMSI)
4. **Nho nguoi khac lam viec ho** (COM Abuse — dung wmiprvse, explorer, dllhost)
5. **Van chuyen hang hoa** qua cua sau da chuan bi san (C2 qua WordPress)

Kazuar v3 Loader lam dung tat ca nhung dieu tren, trong the gioi so.

### So do tong quan

```
 Nạn nhân chạy VBScript
       |
       v
 [Stage 0] 8RWRLT.vbs (VBScript)
       |  - Tao thu muc gia HP
       |  - Tai 5 file tu C2 server
       |  - Tao persistence (tu khoi dong)
       v
 [Stage 1] hpbprndi.exe → load hpbprndiLOC.dll (Native Loader)
       |  - Freeze tat ca thread khac
       |  - Bypass ETW va AMSI (patchless!)
       |  - Hook LoadLibrary return address
       |  - Dung COM de lam moi thu gian tiep
       v
 [Stage 2] dllhost.exe → jtjdypzmb.yqg (.NET COM Assembly)
       |  - Bypass ETW/AMSI lan 2
       |  - Giai ma 3 payload bang AES
       |  - Load vao bo nho (khong ghi file)
       v
 [Stage 3] KERNEL + WORKER + BRIDGE (trong bo nho)
       |  - KERNEL: dieu phoi, keylog, cau hinh
       |  - WORKER: theo doi antivirus
       |  - BRIDGE: lien lac voi C2
       v
 [C2] WordPress bi hack ← Hacker dieu khien tu xa
```

---

## 2. STAGE 0: VBSCRIPT — "NGUOI DUA THU"

### VBScript la gi?

VBScript la ngon ngu script co san tren moi may Windows (tu Windows 98!).
No co the chay truc tiep ma khong can cai dat gi them.
Giong nhu viec ban co the mo Notepad tren bat ky may Windows nao —
VBScript cung "co san" nhu vay.

### No lam gi?

**Buoc 1: Tao thu muc gia mao HP**

```
%LOCALAPPDATA%\Programs\HP\Printer\Driver
```

Tai sao lai gia mao HP? Vi khi nguoi dung hoac IT admin nhin vao,
ho se nghi: "A, day la driver may in HP, binh thuong." va bo qua.

**Buoc 2: Tai 5 file tu server hacker**

Script dung 2 cong cu co san cua Windows:
- `WinHttp.WinHttpRequest.5.1` — de tai file (giong nhu trinh duyet)
- `ADODB.Stream` — de ghi file ra o cung (ghi kieu binary)

Tai sao khong dung cach thuong (nhu `wget` hay `curl`)?
Vi ADODB.Stream la COM object — mot so phan mem bao mat khong giam sat no.

5 file duoc tai ve:

| File | La gi? |
|------|--------|
| `hpbprndi.exe` | File HP **that**, co chu ky so hop le |
| `hpbprndiLOC.dll` | File **doc hai**, gia lam DLL ngon ngu cua HP |
| `jayb.dadk` | Payload KERNEL (da ma hoa) |
| `kgjlj.sil` | Payload WORKER (da ma hoa) |
| `pkrfsu.ldy` | Payload BRIDGE (da ma hoa) |

**Buoc 3: Tu dong chay moi lan bat may**

Ghi vao Registry:
```
HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
Ten: "Hewlett Packard Drivers"
Gia tri: duong dan den hpbprndi.exe
```

Moi lan ban dang nhap Windows → Windows tu dong chay `hpbprndi.exe`
→ kich hoat malware.

**Buoc 4: Thu thap thong tin may**

Script thu thap: ten may, ten user, domain, danh sach cac chuong trinh dang chay...
Gui ve server hacker qua HTTPS.

### Vi sao VBScript hieu qua?

- Co san tren MOI may Windows (khong can cai dat)
- Khong bi danh dau la "nguy hiem" nhu .exe
- Co the goi truc tiep COM objects (nen tang cho toan bo chuoi tan cong)

---

## 3. STAGE 1: NATIVE LOADER — "KE DOT NHAP"

### 3.1 DLL Sideloading — Gi?

**Van de can hieu truoc**: Khi mot chuong trinh `.exe` can dung chuc nang tu file `.dll`,
no "tim" file DLL theo thu tu:

1. Thu muc chua file .exe ← **TIM O DAY TRUOC**
2. Thu muc System32
3. Thu muc Windows
4. Cac thu muc trong PATH

**Chieu tro**: Hacker dat file DLL doc hai **cung ten** voi DLL ma chuong trinh HP can,
trong **cung thu muc** voi file .exe HP.

```
Thu muc Driver/
  ├── hpbprndi.exe      ← File HP THAT (co chu ky so)
  └── hpbprndiLOC.dll   ← File DOC HAI (gia lam DLL ngon ngu)
```

Khi `hpbprndi.exe` chay → no tu dong tim `hpbprndiLOC.dll` → load file doc hai.

**Tai sao hieu qua?**
- File .exe co CHU KY SO cua HP → phan mem bao mat tin tuong
- Viec load DLL la hanh vi BINH THUONG cua MFC applications
- Ten DLL tuan theo quy tac chuan (`*LOC.dll` = satellite DLL cho ngon ngu)

### 3.2 Obfuscation — Lam roi code

Khi nha phan tich mo file DLL trong IDA Pro de doc code, ho se gap:

#### a) Fake API calls (Goi API gia)

```c
// Code thuc te trong loader:
result = GetSystemMetrics(0);     // Goi API Windows that
// ... nhung KHONG BAO GIO dung ket qua!
```

Muc dich: Lam cho cong cu phan tich nghi rang API nay quan trong,
mat thoi gian dieu tra.

#### b) Junk code (Code rac)

```c
if (some_variable > 12345) {    // Dieu kien LUON DUNG hoac LUON SAI
    for (int i = 0; i < 100; i++) {
        x = x * 3 + 7;         // Tinh toan VO NGHIA
    }
}
```

Code nay chay nhung KHONG LAM GI. No chi de lam cho file lon hon,
kho doc hon, va mat nhieu thoi gian phan tich hon.

#### c) Ma hoa chuoi XOR

Moi ten API (nhu "CreateFile", "WriteFile"...) deu bi ma hoa.
Thay vi viet:
```c
GetProcAddress(module, "AmsiScanBuffer");
```

Malware viet:
```c
char encrypted[] = {0x12, 0x9A, 0x3F, ...};  // "AmsiScanBuffer" da ma hoa
decrypt(encrypted, key);                        // Giai ma tai runtime
GetProcAddress(module, encrypted);              // Roi moi dung
```

→ Khi antivirus quet file, no KHONG THAY ten "AmsiScanBuffer" dau ca.
Chi khi code chay thi ten moi xuat hien.

#### d) Nested callbacks — Nhay lung tung

Thay vi goi code A → B → C theo thu tu binh thuong:

```
DllMain goi EnumWindows(callback_A)
  callback_A goi EnumSystemCodePagesW(callback_B)
    callback_B goi EnumResourceTypesW(callback_C)
      callback_C goi EnumDesktopsW(callback_D)
        callback_D → code that su
```

Code nhay qua nhieu tang callback, lam cho cong cu phan tich
khong the ve duoc "ban do" dung cua luong thuc thi.

### 3.3 Thread Suspension — Dong bang moi thu

**Giai thich don gian**:

Mot chuong trinh co the chay nhieu "luong" (thread) cung luc —
giong nhu nhieu nguoi lam viec song song.

Malware **tam dung TAT CA cac thread khac** trong chuong trinh,
chi de thread cua minh chay.

Tai sao? Vi:
- Neu co thread nao cua phan mem bao mat dang giam sat → no bi dung
- Khong ai can tro khi malware thay doi bo nho va dang ky

**Cach lam**:

```
1. Liet ke tat ca thread trong process (CreateToolhelp32Snapshot)
2. Voi moi thread (tru thread hien tai):
   → Mo thread (OpenThread)
   → Tam dung no (SuspendThread)
```

### 3.4 Control Flow Redirection — Chieu tro thong minh nhat

**Day la ky thuat sang tao nhat cua Kazuar v3.**

> POC cua tac gia: https://github.com/TheEnergyStory/LoadLibraryControlFlowRedirection

**Giai thich don gian bang vi du doi thuc:**

Tuong tuong ban goi dien pizza:
1. Ban goi → nha hang (LoadLibraryA)
2. Nha hang chuyen cho bep (LoadLibraryExA)
3. Bep lam xong pizza (LoadLibraryExW)
4. Pizza duoc tra ve cho ban qua nha hang

**Chieu tro**: Hacker chen vao buoc 4 — khi pizza "tra ve" qua nha hang,
no khong tra cho ban ma **re vao phong khac** (code doc hai) truoc,
roi moi tra cho ban binh thuong.

**Chi tiet ky thuat:**

```
Stack khi LoadLibraryExW dang chay:

[LoadLibraryExW]  ← Dang chay
[LoadLibraryExA]  ← Se return ve day
[LoadLibraryA]    ← Se return ve day
[DllMain]         ← Se return ve day

Hacker:
1. Tim vi tri "return address" cua LoadLibraryExA tren stack
2. Luu byte goc tai vi tri do
3. Ghi de bang lenh CALL den code doc hai
4. Khi LoadLibraryExW xong → return → nhay vao code doc hai
5. Code doc hai chay xong → khoi phuc byte goc → moi thu binh thuong
```

**Tai sao kho phat hien?**
Vi sau khi hook chay xong, no **TU DON DEP** — khoi phuc byte goc.
Neu ban kiem tra bo nho sau do, moi thu trong binh thuong.
Khong co dau vet nao con lai.

---

## 4. COM ABUSE — "MUON TAY NGUOI KHAC LAM VIEC BAN"

### COM la gi? (Giai thich sieu don gian)

COM (Component Object Model) giong nhu **dich vu giao hang**.

- Ban muon gui thu → ban den buu dien (COM object "Mail")
- Ban muon doc Excel → ban goi Excel COM object
- Ban muon ghi file → ban dung ADODB.Stream

Moi "dich vu" co mot **ma so duy nhat** goi la CLSID (giong so CMND).
Windows tim CLSID trong Registry de biet load chuong trinh nao.

**Thu tu tim kiem**:
1. HKCU (registry cua USER) ← **TIM TRUOC**
2. HKLM/HKCR (registry cua MAY) ← Tim sau

### Kazuar lam dung COM nhu the nao?

#### Buoc 1: "Nhan ban" ADODB.Stream

Malware **copy** dang ky COM cua ADODB.Stream tu HKCR (may) sang HKCU (user).

Tai sao? Vi EDR (phan mem bao mat) thuong giam sat HKCR/HKLM (toan may).
HKCU it bi giam sat hon. Va vi Windows tim HKCU truoc, ban copy ADODB.Stream
se duoc dung thay vi ban goc.

#### Buoc 2: Dung WMI de ghi Registry

**Van de**: Neu malware truc tiep ghi Registry, EDR se ghi nhan:
```
Process: malware.dll → ghi Registry → CANH BAO!
```

**Giai phap**: Dung WMI (Windows Management Instrumentation):

```
Malware → goi WMI → wmiprvse.exe ghi Registry
```

Khi EDR kiem tra log:
```
Process: wmiprvse.exe → ghi Registry → "A, day la Windows WMI, binh thuong."
```

WMI la cong cu quan ly he thong cua Windows, nen hanh vi cua `wmiprvse.exe`
ghi Registry la **hoan toan binh thuong** trong mat EDR.

#### Buoc 3: Tao folder bang explorer.exe

Thay vi tu tao folder (se bi EDR ghi nhan), malware:

```
Malware → goi CLSID_ShellWindows → explorer.exe tao folder
```

EDR thay: `explorer.exe` tao folder → **binh thuong 100%**.

#### Buoc 4: Ghi file bang ADODB.Stream

Thay vi dung `CreateFile` / `WriteFile` (bi EDR hook):

```
Malware → tao ADODB.Stream → Open → Write → SaveToFile → Close
```

ADODB.Stream la COM object, khong di qua cac API file thong thuong
ma EDR dang giam sat.

#### Buoc 5: Dang ky COM class cho .NET assembly

Malware tao 3 CLSID entries trong Registry, tro den:
- `mscoree.dll` — file CLR runtime (trinh chay .NET) cua WINDOWS
- `jtjdypzmb.yqg` — file .NET assembly DOC HAI

Khi Windows load COM object nay → `mscoree.dll` load file .NET doc hai
→ chay trong `dllhost.exe` (COM surrogate).

#### Buoc 6: Kich hoat — Moi thu chay trong dllhost.exe

```
CoCreateInstance(CLSID)
  → Windows tim Registry
  → Thay InprocServer32 = mscoree.dll
  → mscoree.dll khoi dong CLR (.NET runtime)
  → CLR load jtjdypzmb.yqg
  → Code doc hai chay trong dllhost.exe
```

**Ket qua tong hop — Attribution Misdirection:**

| Viec lam          | Ai lam (theo EDR) | That ra ai lam |
|-------------------|-------------------|----------------|
| Ghi Registry      | wmiprvse.exe      | Malware (qua WMI) |
| Tao folder        | explorer.exe      | Malware (qua Shell COM) |
| Ghi file          | (khong thay)      | Malware (qua ADODB.Stream) |
| Chay .NET payload | dllhost.exe       | Malware (qua COM surrogate) |

→ Khong co tien trinh nao "dang ngo" trong mat EDR!

> POC tao folder qua COM Shell:
> https://github.com/TheEnergyStory/ShellWindowComFolderCreate

---

## 5. EVASION TECHNIQUES — "NGHE THUAT TANG HINH"

### 5.1 ETW la gi? Tai sao can tat?

**ETW (Event Tracing for Windows)** giong nhu **he thong camera an ninh** cua Windows.

Moi hoat dong quan trong deu duoc ghi lai:
- Load DLL → ghi
- Tao process → ghi
- Ket noi mang → ghi
- Ghi Registry → ghi

**EDR (phan mem bao mat doanh nghiep) doc ETW de phat hien hanh vi dang ngo.**

Neu tat ETW → EDR bi "mu" → khong thay malware lam gi.

### 5.2 AMSI la gi? Tai sao can tat?

**AMSI (Antimalware Scan Interface)** giong nhu **may quet an ninh o san bay**.

Truoc khi code .NET hoac PowerShell chay, Windows gui code do den antivirus de quet.
Neu "sach" → cho chay. Neu "doc" → chan.

Neu tat AMSI → antivirus khong duoc gui code de quet
→ code doc hai chay thoai mai.

### 5.3 Cach bypass truyen thong (Patch-based) va van de

**Cach cu**: Ghi de (patch) dau ham `AmsiScanBuffer` bang lenh `RET` (return ngay).

```
Truoc khi patch:
  AmsiScanBuffer:
    push rbp          ← Lenh goc
    mov rbp, rsp
    ...               ← Logic quet

Sau khi patch:
  AmsiScanBuffer:
    ret                ← Return ngay, KHONG quet gi ca
    mov rbp, rsp       ← Khong bao gio chay den day
    ...
```

**Van de**: EDR hien dai so sanh bo nho voi file tren dia.
Thay khong khop → **CANH BAO!**

### 5.4 Patchless bypass cua Kazuar v3 — Dung Hardware Breakpoints

> POC: https://github.com/TheEnergyStory/PatchlessEtwAndAmsiBypass

**Day la phan phuc tap nhat, toi se giai thich tung khai niem:**

#### Hardware Breakpoint la gi?

CPU (bo xu ly) co cac **thanh ghi dac biet** goi la Debug Registers (Dr0-Dr7):

```
Dr0: Dia chi breakpoint 1
Dr1: Dia chi breakpoint 2
Dr2: Dia chi breakpoint 3
Dr3: Dia chi breakpoint 4
Dr6: Status (breakpoint nao da kich hoat)
Dr7: Dieu khien (bat/tat tung breakpoint)
```

Khi CPU dang thuc thi code, neu dia chi hien tai **TRUNG** voi dia chi
trong Dr0-Dr3 → CPU tu dong **DUNG LAI** va tao exception.

**DIEM QUAN TRONG**: Hardware breakpoint **KHONG sua doi code trong bo nho**.
CPU tu dung khi gap dia chi do. Code van nguyen ven.

#### VEH (Vectored Exception Handler) la gi?

Khi exception xay ra (vi du hardware breakpoint triggered),
Windows goi cac **handler** de xu ly.

VEH la co che dang ky handler chay **TRUOC** tat ca cac handler khac.

```
Exception xay ra
  → VEH handler chay TRUOC
  → SEH handlers chay sau
  → Windows default handler chay cuoi
```

#### NtContinue la gi?

La ham kernel (cap thap nhat) de **ap dung trang thai CPU** va tiep tuc thuc thi.
"Trang thai CPU" (CONTEXT) gom tat ca register: RAX, RBX, RIP, Dr0-Dr7...

Tai sao khong dung `SetThreadContext`?
Vi EDR thuong **hook** `SetThreadContext` (giam sat no).
`NtContinue` it bi giam sat hon.

#### Quy trinh bypass 8 buoc

```
Buoc 1: Dang ky VEH handler
  → "Khi co exception, goi ham X cua toi truoc"

Buoc 2: Tim dia chi 2 ham can bypass
  → NtTraceControl (ham noi bo cua ETW)
  → AmsiScanBuffer (ham quet AMSI)

Buoc 3: Chup trang thai CPU hien tai
  → GetThreadContext → lay toan bo register

Buoc 4: Dat hardware breakpoints
  → Dr0 = dia chi NtTraceControl
  → Dr1 = dia chi AmsiScanBuffer
  → Dr7 = bat ca 2 breakpoint o che do EXECUTE

Buoc 5: Ap dung bang NtContinue
  → Thay doi co hieu luc ngay lap tuc

--- Khi code goi NtTraceControl (ETW logging) ---

Buoc 6a: CPU gap dia chi trong Dr0 → DUNG → tao exception
  → VEH handler chay
  → Handler dat RIP (con tro lenh) = return address
  → NtTraceControl CHUA BAO GIO THUC SU CHAY
  → ETW khong ghi gi ca

--- Khi code goi AmsiScanBuffer (quet antivirus) ---

Buoc 6b: CPU gap dia chi trong Dr1 → DUNG → tao exception
  → VEH handler chay
  → Handler tim con tro AMSI_RESULT tren stack
  → Ghi de gia tri = AMSI_RESULT_CLEAN (0 = sach)
  → Dat RAX = S_OK (0 = thanh cong)
  → Dat RIP = return address
  → AmsiScanBuffer CHUA BAO GIO THUC SU CHAY
  → Antivirus nhan duoc ket qua "code sach, cho chay"
```

#### Tai sao phuong phap nay "vo hinh"?

```
So sanh:

Patch-based (cu):
  - Sua code trong bo nho           → EDR phat hien
  - Byte khong khop voi file goc    → CANH BAO
  - Anh huong moi thread            → De phat hien

Patchless (Kazuar v3):
  - KHONG sua code trong bo nho     → EDR khong thay gi
  - Byte van khop voi file goc      → Khong canh bao
  - Chi anh huong thread hien tai   → Kho phat hien
  - Debug register it bi giam sat   → Hau het EDR bo qua
```

---

## 6. STAGE 2: .NET COM ASSEMBLY — "CAU NOI"

### 6.1 CLR Bridging — The gioi Native gap the gioi .NET

**Van de**: Stage 1 la code C/C++ (native). Stage 3 la code C#/.NET (managed).
Hai the gioi nay "noi ngon ngu khac nhau".

**Giai phap**: COM dong vai tro "phien dich vien":

```
Code C/C++ (native)
  → Goi COM interface
  → CLR (Common Language Runtime) dich
  → Code C#/.NET chay
```

CLR tao mot "lop boc" goi la **COM Callable Wrapper (CCW)**
de code native co the goi code .NET nhu goi COM binh thuong.

### 6.2 Pipeline giai ma — Chi tiet cho nguoi moi

Method `EeseOleAscaUtcent` nhan:
- `byte[]` payload da ma hoa
- `string` seed = "2337973361"
- 3 `bool` flags (user/domain/machine binding — tat ca OFF trong mau nay)

**Pipeline:**

```
Buoc 1: Tao seed
  seed = "2337973361"
  (Neu flags bat: seed = domain + machine + user + "2337973361")

Buoc 2: Tinh Key va IV
  Key = SHA256("2337973361") → 32 bytes (cho AES-256)
  IV  = MD5("2337973361")   → 16 bytes (cho AES block)

Buoc 3: Giai ma AES-256-CBC
  plaintext_padded = AES_CBC_Decrypt(payload, Key, IV)

Buoc 4: Bo padding ISO10126
  byte cuoi cho biet can bo bao nhieu byte

Buoc 5: Giai nen (Raw Inflate)
  plaintext = zlib.decompress(plaintext_padded)
  → Ket qua la file .NET assembly (PE file bat dau bang "MZ")
```

**Vi du cu the:**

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

# Bo ISO10126 padding
pad_len = decrypted[-1]
decrypted = decrypted[:-pad_len]

# Raw inflate
result = zlib.decompress(decrypted, -15)
# result bat dau bang b"MZ" → file PE hop le
```

### 6.3 Bypass ETW/AMSI lan 2

**Tai sao can bypass LAN NUA?**

Stage 2 chay trong `dllhost.exe` — mot **tien trinh MOI**.
Hardware breakpoints (Dr0-Dr7) la **per-thread**, khong duoc ke thua
qua tien trinh moi.

→ Bypass tu Stage 1 KHONG con hieu luc → can setup lai.

Lan nay dung C# (thay vi C/C++):
```csharp
// Lay dia chi ham can bypass
var ntTraceControl = GetProcAddress(ntdll, "NtTraceControl");
var amsiScanBuffer = GetProcAddress(amsi, "AmsiScanBuffer");

// Chuyen thanh delegate de goi tu C#
var func = GetDelegateForFunctionPointer(ntTraceControl, typeof(NtTraceControlDelegate));

// Dat hardware breakpoints giong Stage 1
// ...
```

---

## 7. STAGE 3: KAZUAR PAYLOADS — "VU KHI CHINH"

### 3 Module

```
┌──────────────────────────────────────────────────────┐
│                    KERNEL                             │
│  (TyntGextctidv.exe)                                 │
│  - Dieu phoi chinh: nhan lenh tu C2                  │
│  - Keylogging: ghi lai phim bam                      │
│  - Quan ly cau hinh va task                          │
│  - Agent label: AGN-RR-01                            │
│  - Data dir: C:\ProgramData\WindowsGraphicalDevice   │
└──────────────┬───────────────────┬───────────────────┘
               │                   │
    ┌──────────▼──────────┐  ┌────▼──────────────────┐
    │      WORKER          │  │       BRIDGE           │
    │ (SthtbMexprVacu.exe) │  │ (CokeCefshsVeit.exe)  │
    │                      │  │                        │
    │ Theo doi antivirus:  │  │ Lien lac C2:           │
    │ - Kaspersky (avp)    │  │ - HTTP / WebSocket     │
    │ - Symantec (ccSvcH)  │  │ - WordPress bi hack:  │
    │ - Dr.Web (dwengine)  │  │   originalapk.com     │
    │ - Defender (MsMpEng) │  │   northernfruit.com   │
    │                      │  │   arianeconseil.online │
    │ Dieu chinh hanh vi   │  │                        │
    │ theo AV dang chay    │  │ Exfiltration data      │
    └──────────────────────┘  └────────────────────────┘
```

### C2 qua WordPress bi hack

Hacker khong tu dung server cua minh lam C2 (de bi chan).
Ho **hack cac trang WordPress hop phap** roi cai "cua sau" trong do.

```
Nan nhan → HTTPS → WordPress (trang web binh thuong)
                      └→ /wp-content/plugins/loginizer/styles/  ← Backdoor an
                                                                     |
                                                           Hacker doc lenh o day
```

Tai sao hieu qua:
- Domain la trang web **hop phap** → khong nam trong blacklist
- Traffic HTTPS → noi dung bi ma hoa → khong bi doc
- Duong dan `/wp-content/plugins/` la **chuan WordPress** → khong nghi ngo
- Neu bi phat hien → chi can chuyen sang trang WordPress khac

---

## 8. POC CUA TAC GIA

Tac gia Dominik Reichel da public 3 POC tren GitHub:

### 8.1 LoadLibraryControlFlowRedirection

**Link**: https://github.com/TheEnergyStory/LoadLibraryControlFlowRedirection

**La gi**: Demo ky thuat hook return address cua LoadLibrary
de chay code tu y sau khi DLL load xong.

**Lien quan den Kazuar**: Day la cach Stage 1 chay code doc hai
sau khi hpbprndi.exe load xong DLL.

### 8.2 PatchlessEtwAndAmsiBypass

**Link**: https://github.com/TheEnergyStory/PatchlessEtwAndAmsiBypass

**La gi**: Demo bypass ETW va AMSI bang hardware breakpoints (Dr0/Dr1/Dr7)
+ VEH handler + NtContinue.

**Lien quan den Kazuar**: Day la cach Stage 1 va Stage 2 tat
he thong giam sat cua Windows ma KHONG sua doi code trong bo nho.

### 8.3 ShellWindowComFolderCreate

**Link**: https://github.com/TheEnergyStory/ShellWindowComFolderCreate

**La gi**: Demo tao folder thong qua COM Shell (CLSID_ShellWindows),
viec tao folder duoc thuc hien boi explorer.exe thay vi process doc hai.

**Lien quan den Kazuar**: Day la cach Stage 1 tao folder
ma EDR chi thay explorer.exe lam, khong thay malware.

---

## 9. TONG KET

### Toan bo chuoi tan cong trong 1 hinh

```
                     NGUOI DUNG
                        |
                   Chay VBScript
                        |
                        v
    ┌───────────────────────────────────────┐
    │  VBScript (8RWRLT.vbs)                │
    │  1. Tao folder gia HP                 │
    │  2. Tai 5 file tu C2                  │
    │  3. Dang ky Run key (persistence)     │
    │  4. Thu thap thong tin may             │
    └───────────────────┬───────────────────┘
                        │ Khoi dong lai
                        v
    ┌───────────────────────────────────────┐
    │  hpbprndi.exe (HP signed)             │
    │  → Sideload hpbprndiLOC.dll           │
    └───────────────────┬───────────────────┘
                        │
                        v
    ┌───────────────────────────────────────┐
    │  NATIVE LOADER (hpbprndiLOC.dll)      │
    │  1. Freeze tat ca thread khac         │
    │  2. Hook LoadLibrary return address   │
    │  3. Bypass ETW (Dr0 + VEH)           │
    │  4. Bypass AMSI (Dr1 + VEH)          │
    │  5. COM: ghi Registry qua wmiprvse   │
    │  6. COM: tao folder qua explorer     │
    │  7. COM: ghi file qua ADODB.Stream   │
    │  8. Dang ky .NET assembly lam COM    │
    │  9. CoCreateInstance → dllhost.exe   │
    └───────────────────┬───────────────────┘
                        │
                        v
    ┌───────────────────────────────────────┐
    │  dllhost.exe (COM surrogate)          │
    │  → Load .NET assembly (jtjdypzmb.yqg) │
    │  1. Bypass ETW/AMSI lan 2            │
    │  2. Giai ma payload (AES-256-CBC)    │
    │  3. Load 3 module vao bo nho         │
    └───────┬───────────┬───────────┬───────┘
            │           │           │
            v           v           v
    ┌───────────┐ ┌──────────┐ ┌──────────┐
    │  KERNEL   │ │  WORKER  │ │  BRIDGE  │
    │ Dieu phoi │ │ Theo doi │ │ C2 comms │
    │ Keylog    │ │ AV prods │ │ Exfil    │
    └───────────┘ └──────────┘ └──────────┘
                                    │
                                    v
                        ┌──────────────────┐
                        │ WordPress bi hack │
                        │ (C2 servers)      │
                        └──────────────────┘
```

### 4 nhom ky thuat Evasion chinh

| Nhom | Ky thuat | Muc dich |
|------|----------|----------|
| **Anti-Analysis** | XOR strings, fake API, junk code, nested callbacks, .NET obfuscation | Lam cham nha phan tich |
| **Defense Evasion** | Patchless ETW/AMSI, AES encryption, host binding, thread suspension | Vo hieu hoa phan mem bao mat |
| **Attribution Misdirection** | DLL sideloading, WMI registry, COM Shell folder, COM surrogate, ADODB.Stream | Day hanh vi sang process hop phap |
| **Stealth C2** | WordPress C2, HTTPS, Let's Encrypt fake cert, Run key gia HP | Che giau giao tiep va duy tri |

### MITRE ATT&CK chính

| ID | Ky thuat | O dau trong Kazuar |
|----|----------|-------------------|
| T1059.005 | Visual Basic | VBScript ban dau |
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
