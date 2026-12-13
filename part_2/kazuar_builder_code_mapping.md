# Kazuar v3 Builder — Giải thích Code & Mapping POC

> Tài liệu này giải thích từng phần trong `kazuar_builder.py` tương ứng với
> kỹ thuật nào của Kazuar v3 và POC nào của tác giả (Dominik Reichel).

---

## Tổng quan POC của tác giả

| POC Repository | Kỹ thuật | Trong Kazuar |
|----------------|----------|--------------|
| [PatchlessEtwAndAmsiBypass](https://github.com/TheEnergyStory/PatchlessEtwAndAmsiBypass) | Bypass ETW/AMSI bằng Hardware Breakpoints + VEH | Stage 1 & 2 |
| [LoadLibraryControlFlowRedirection](https://github.com/TheEnergyStory/LoadLibraryControlFlowRedirection) | Hook return address của LoadLibrary trên stack | Stage 1 |
| [ShellWindowComFolderCreate](https://github.com/TheEnergyStory/ShellWindowComFolderCreate) | Tạo folder qua COM Shell → explorer.exe thực thi | Stage 1 |

**Builder script tập trung vào phần mã hóa/giải mã** — phần mà Python có thể tái tạo đầy đủ.
Các kỹ thuật runtime (hardware breakpoints, COM abuse, DLL sideloading) là kỹ thuật OS-level
chỉ chạy được trên Windows native, nên chỉ được giải thích trong tài liệu, không tái tạo bằng Python.

---

## 1. XOR String Obfuscation

### Code gốc (C# — ILSpy decompiled)

| File C# | Class/Method | Vai trò |
|---------|-------------|---------|
| `SetelpSvonseluee.cs` | static constructor | Định nghĩa 4 hằng số PRF (SeLLAduluterie, EsorsonddvCtaind, StsIcettenEvioodg, CosoRareerrc) |
| `GenermprveVennoli.cs` | `GenermprveVennoli(seed, index)` | Hàm PRF — tạo keystream byte từ cặp (seed, index) |
| `OpanduplldGessegeq.cs` | `OpanduplldGessegeq(array, length)` | Giải mã chuỗi: lấy seed từ `array[0] ^ GLOBAL_KEY`, XOR từng int32 với PRF |
| `CorrypanEncalle.cs` | gọi `OpanduplldGessegeq` | Wrapper — truyền mảng int đã mã hóa + length |

### Mapping sang Python

```
SetelpSvonseluee.cs  →  GLOBAL_KEY, C1, C2, C3 (dòng 23-27)
GenermprveVennoli.cs →  prf_keystream(seed, index) (dòng 42-48)
OpanduplldGessegeq   →  xor_decrypt_string() (dòng 63-72)
CorrypanEncalle       →  xor_encrypt_string() (dòng 52-61)
```

### Thuật toán PRF chi tiết

Tác giả dùng PRF (Pseudo-Random Function) tùy chỉnh để tạo keystream:

```python
# C# gốc (GenermprveVennoli):
#   state1 = index * C1 + seed                    # linear combination
#   state2 = (state1 ^ (state1 >>> 8)) + C2       # xorshift + add
#   state3 = (state2 ^ (state2 << 8)) * C3        # xorshift + multiply
#   return   state3 ^ (state3 >>> 8)               # final xorshift

def prf_keystream(seed, index):
    state1 = _i32(index * _i32(C1) + _i32(seed))
    state2 = _i32((state1 ^ (_u32(state1) >> 8)) + _i32(C2))
    state3 = _i32((state2 ^ ((state2 << 8) & 0xFFFFFFFF)) * _i32(C3))
    return _u32(state3 ^ (_u32(state3) >> 8))
```

**Lưu ý quan trọng**: Python int là arbitrary precision, C# int là 32-bit có dấu.
`_i32()` và `_u32()` mô phỏng overflow behavior của C# — thiếu chúng thì kết quả sai hoàn toàn.

### Quy trình mã hóa chuỗi

```
Input: "AmsiScanBuffer"

1. Encode UTF-8 → bytes
2. Pad lên bội số 4
3. Random 4 bytes → raw_seed
4. seed = raw_seed ^ GLOBAL_KEY ^ mvid_key
5. Chia data thành mảng int32 (little-endian)
6. encoded[0] = raw_seed (seed material)
7. encoded[i] = plain_int[i] ^ prf_keystream(seed, i)

Output: [int0, int1, int2, ...], output_length
```

Khi giải mã, `encoded[0]` được XOR lại với `GLOBAL_KEY` để khôi phục seed,
rồi dùng PRF để tạo lại keystream và XOR ngược.

---

## 2. Native Loader XOR

### Code gốc

Phần này từ native code (C/C++) trong `hpbprndiLOC.dll`, không có source C# trực tiếp.
Tác giả mô tả 2 thuật toán XOR trong bài viết:

### Thuật toán 1: Three-key running XOR

```python
def native_xor_three_key(data, key1, key2, key3):
    k1, k2, k3 = key1, key2, key3
    for mỗi byte:
        running_key = (k1 + k2 ^ k3)      # tổ hợp 3 key
        output = byte ^ running_key
        k1 = (k1 + 3)                      # key 1: tăng tuyến tính
        k2 = (k2 ^ (k1 + 7))              # key 2: phụ thuộc key 1 mới
        k3 = (k3 + k2 + 1)                # key 3: phụ thuộc key 2 mới
```

Mỗi byte dùng key khác nhau. Vì XOR đối xứng + cùng key update,
nên encrypt và decrypt là **cùng một hàm**.

### Thuật toán 2: Multiplicative key stream

```python
def native_xor_multiplicative(data, constant, multiplier):
    c = constant
    for mỗi khối 4 bytes:
        key_bytes = c (little-endian)
        output = chunk ^ key_bytes
        c = (c * multiplier) mod 2^32      # LCG-style update
```

Dùng Linear Congruential Generator (LCG) để tạo key stream.
`constant * multiplier^n` cho khối thứ n.

---

## 3. Key Derivation

### Code gốc (C#)

| File C# | Method | Vai trò |
|---------|--------|---------|
| `WingmitDiokonem.cs` | — | SHA256 hash |
| `StcmbecconRssbjecti.cs` | — | MD5 hash |
| `SertyRetsSiss.cs` | gọi SHA256/MD5 | Tạo Key và IV từ seed |

### Mapping sang Python

```python
# WingmitDiokonem.cs → SHA256
def derive_key(seed):
    return hashlib.sha256(seed.encode("utf-8")).digest()   # 32 bytes → AES-256

# StcmbecconRssbjecti.cs → MD5
def derive_iv(seed):
    return hashlib.md5(seed.encode("utf-8")).digest()      # 16 bytes → AES IV
```

Seed mặc định của Kazuar v3: `"2337973361"`

```
Key = SHA256("2337973361") = 7e16afd5e98f0730a149a7309e9fe9d648755bf3072e827b853d4d00a58664d9
IV  = MD5("2337973361")    = ddc934ac57ebeeae25c6d1a195d5da12
```

---

## 4. Encryption Pipeline

### Code gốc (C#)

| File C# | Vai trò |
|---------|---------|
| `GaldpadngiPoro.cs` | Pipeline chính: compress → encrypt |
| `EeseOleAscaUtcent.cs` | Entry point: nhận payload + seed + flags, gọi pipeline |

### Pipeline mã hóa (encrypt)

```
Plaintext (.NET assembly — file MZ)
    │
    ▼
Raw Deflate (zlib compress, bỏ header 2 bytes và trailer 4 bytes)
    │
    ▼
PKCS7 Padding (pad lên bội số 16 — AES block size)
    │
    ▼
AES-256-CBC Encrypt (Key = SHA256(seed), IV = MD5(seed))
    │
    ▼
Ciphertext
```

### Pipeline giải mã (decrypt) — ngược lại

```
Ciphertext
    │
    ▼
AES-256-CBC Decrypt
    │
    ▼
Remove PKCS7 Padding
    │
    ▼
Raw Inflate (zlib decompress với wbits=-15)
    │
    ▼
Plaintext (.NET assembly)
```

### Trong Python

```python
def encrypt_payload(plaintext, seed):
    compressed = zlib.compress(plaintext, level=9)[2:-4]  # bỏ zlib header/trailer → raw deflate
    return aes_cbc_encrypt(compressed, derive_key(seed), derive_iv(seed))
```

**Tại sao `[2:-4]`?** `zlib.compress()` trả về format zlib (header 2B + data + checksum 4B).
Kazuar v3 dùng raw deflate (không có header/checksum), nên cắt bỏ.

**Tại sao `wbits=-15`?** Giá trị âm = raw inflate (không mong đợi zlib/gzip header).

---

## 5. Evasion Features

### 5a. Machine Binding

**Code gốc**: `EeseOleAscaUtcent.cs` — 3 tham số bool:
- `text` = domain name (`OsticalHionerte.CesesouiScuCia`)
- `text2` = machine name (`OsticalHionerte.SletcleEsedBar`)
- `text3` = username (`OsticalHionerte.DalioncaleDsat`)

Nếu bật: `seed = text3 + text2 + text + "2337973361"`

```python
# Python tương đương:
def build_machine_bound_seed(base_seed):
    return get_machine_id() + base_seed  # hostname + username + domain + seed
```

→ Payload chỉ giải mã được trên **đúng máy** đã tạo nó.

### 5b. XOR Header Obfuscation

**Builder thêm**: XOR toàn bộ header (magic + flags + size + hash) bằng `derive_key(seed)`.

Mục đích: file scanner không thấy magic bytes `"KZ3B"` → khó nhận dạng format.
Khi extract: thử XOR 4 byte đầu, nếu ra `"KZ3B"` thì biết header đã bị XOR → giải.

### 5c. Anti-Tamper

**Builder thêm**: SHA256 hash của phần encrypted payload, lưu trong header.
Khi extract: tính lại hash, so sánh → phát hiện nếu file bị sửa.

Tương tự khái niệm MVID binding trong Kazuar — kiểm tra tính toàn vẹn trước khi load.

---

## 6. Builder Output Format

```
Offset  Size    Nội dung
──────  ────    ────────
0x00    4       Magic "KZ3B" (hoặc XOR-obfuscated)
0x04    1       Flags: bit0=xor_obf, bit1=anti_tamper, bit2=machine_bind
0x05    4       Original payload size (uint32 LE)
0x09    32      SHA256 integrity hash (hoặc 0x00*32 nếu anti_tamper=off)
0x29    N       AES-256-CBC encrypted payload (đã Deflate compress trước)
```

### Quy trình build

```
Input bytes
    │
    ├─ machine_binding? → seed = machine_id + base_seed
    │                     (không thì seed = base_seed)
    │
    ├─ encrypt_payload(input, seed)
    │   └─ Deflate → AES-256-CBC
    │
    ├─ anti_tamper? → integrity = SHA256(encrypted)
    │
    ├─ Tạo header: MAGIC + flags + size + integrity
    │
    └─ xor_obfuscation? → XOR header bằng derive_key(seed)
    │
    ▼
Output: header + encrypted_payload
```

---

## 7. Mapping tổng hợp: C# → Python

| C# Class (obfuscated name) | Chức năng | Python function |
|-----------------------------|-----------|-----------------|
| `SetelpSvonseluee` | PRF constants | `GLOBAL_KEY, C1, C2, C3` |
| `GenermprveVennoli` | PRF keystream | `prf_keystream()` |
| `OpanduplldGessegeq` | XOR decrypt string | `xor_decrypt_string()` |
| `CorrypanEncalle` | XOR encrypt wrapper | `xor_encrypt_string()` |
| `WingmitDiokonem` | SHA256 | `derive_key()` |
| `StcmbecconRssbjecti` | MD5 | `derive_iv()` |
| `SertyRetsSiss` | AES setup (Key/IV/Mode/Padding) | `aes_cbc_encrypt/decrypt()` |
| `GaldpadngiPoro` | Encrypt pipeline | `encrypt_payload()` |
| `EeseOleAscaUtcent` | Entry point (seed + flags) | `build_payload()` / `extract_payload()` |
| Native loader (C/C++) | XOR thuật toán 1 & 2 | `native_xor_three_key()` / `native_xor_multiplicative()` |

---

## 8. Các kỹ thuật KHÔNG tái tạo trong Python (chỉ giải thích)

Những kỹ thuật sau là OS-level, chỉ chạy được trên Windows native:

| Kỹ thuật | POC | Lý do không tái tạo |
|----------|-----|---------------------|
| Patchless ETW/AMSI Bypass | [PatchlessEtwAndAmsiBypass](https://github.com/TheEnergyStory/PatchlessEtwAndAmsiBypass) | Cần hardware breakpoints (Dr0-Dr7), VEH, NtContinue — chỉ có trên Windows x64 |
| LoadLibrary Control Flow Redirection | [LoadLibraryControlFlowRedirection](https://github.com/TheEnergyStory/LoadLibraryControlFlowRedirection) | Cần hook return address trên stack — kỹ thuật asm/native |
| COM Shell Folder Create | [ShellWindowComFolderCreate](https://github.com/TheEnergyStory/ShellWindowComFolderCreate) | Cần COM runtime Windows (wmiprvse.exe, explorer.exe, dllhost.exe) |
| DLL Sideloading | — | Cần PE loader Windows và file HP có chữ ký số |
| Thread Suspension | — | Cần CreateToolhelp32Snapshot / SuspendThread — Win32 API |

Xem chi tiết giải thích trong `Kazuar_v3_Explained_For_Beginners.md`.

---

## 9. Cách sử dụng

### Mã hóa payload

```powershell
python kazuar_builder.py -i payload.bin -o packed.bin --seed "2337973361"
```

### Mã hóa với tất cả evasion

```powershell
python kazuar_builder.py -i payload.bin -o packed.bin --seed "2337973361" --evasion enable
```

### Giải mã

```powershell
python kazuar_builder.py -i packed.bin -o unpacked.bin --seed "2337973361" -m decrypt
```

### Chỉ định từng evasion

```powershell
python kazuar_builder.py -i payload.bin -o packed.bin --seed "myseed" ^
    --xor-obfuscation enable --anti-tamper enable --machine-binding disable
```
