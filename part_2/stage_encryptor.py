"""
Stage Encryptor — Encrypt payload với random key cho từng stage

Góp ý #1: Encrypt payload (sử dụng chung thuật toán) để encrypt các stage
           → Gen key mới (random) cho mỗi stage.

Mỗi stage được encrypt bằng AES-256-CBC với key random riêng.
Key của mỗi stage được lưu vào manifest (hoặc embed trong stage trước).

Thuật toán chung: AES-256-CBC (giống Kazuar v3 gốc)
Key derivation: random 32 bytes (thay vì SHA256(seed) cố định)
IV derivation: random 16 bytes (thay vì MD5(seed) cố định)

Sử dụng:
  python stage_encryptor.py encrypt -i stage1.bin stage2.bin stage3.bin -o output_dir/
  python stage_encryptor.py decrypt -i output_dir/ -o decrypted_dir/
  python stage_encryptor.py encrypt -i payload.bin -o packed/ --chain
"""

import argparse
import hashlib
import json
import os
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
from kazuar_builder import (
    aes_cbc_encrypt, aes_cbc_decrypt,
    _pkcs7_pad, _pkcs7_unpad,
    native_xor_three_key
)


STAGE_MAGIC = b"KZ3S"  # Kazuar v3 Stage
MANIFEST_MAGIC = b"KZ3M"  # Kazuar v3 Manifest


def gen_random_key() -> bytes:
    """Generate random AES-256 key (32 bytes)."""
    return os.urandom(32)


def gen_random_iv() -> bytes:
    """Generate random AES IV (16 bytes)."""
    return os.urandom(16)


def encrypt_stage(plaintext: bytes, key: bytes = None, iv: bytes = None,
                  compress: bool = True) -> tuple[bytes, bytes, bytes]:
    """
    Encrypt 1 stage bằng AES-256-CBC với random key/iv.

    Returns: (ciphertext, key, iv)
    """
    if key is None:
        key = gen_random_key()
    if iv is None:
        iv = gen_random_iv()

    if compress:
        data = zlib.compress(plaintext, level=9)[2:-4]  # raw deflate
    else:
        data = plaintext

    encrypted = aes_cbc_encrypt(data, key, iv)

    # Header: [4B magic][4B original_size][4B compressed_size][1B flags][encrypted...]
    flags = 0x01 if compress else 0x00
    header = (STAGE_MAGIC
              + struct.pack("<I", len(plaintext))
              + struct.pack("<I", len(encrypted))
              + struct.pack("<B", flags))
    return header + encrypted, key, iv


def decrypt_stage(stage_data: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt 1 stage."""
    if stage_data[:4] != STAGE_MAGIC:
        raise ValueError("Invalid stage magic")

    original_size = struct.unpack("<I", stage_data[4:8])[0]
    encrypted_size = struct.unpack("<I", stage_data[8:12])[0]
    flags = stage_data[12]
    encrypted = stage_data[13:13 + encrypted_size]

    decrypted = aes_cbc_decrypt(encrypted, key, iv)

    if flags & 0x01:
        decrypted = zlib.decompress(decrypted, -15)

    if len(decrypted) != original_size:
        print(f"[!] Size mismatch: expected {original_size}, got {len(decrypted)}")

    return decrypted


def encrypt_stages_independent(stage_files: list[str],
                               output_dir: str) -> dict:
    """
    Encrypt nhiều stage độc lập, mỗi stage có key riêng.
    Key được lưu vào manifest.json.
    """
    os.makedirs(output_dir, exist_ok=True)
    manifest = {"version": 1, "mode": "independent", "stages": []}

    for i, stage_file in enumerate(stage_files):
        with open(stage_file, "rb") as f:
            plaintext = f.read()

        encrypted, key, iv = encrypt_stage(plaintext)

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

        print(f"[+] Stage {i}: {os.path.basename(stage_file)} "
              f"({len(plaintext)} -> {len(encrypted)} bytes)")
        print(f"    Key: {key.hex()[:16]}...")
        print(f"    IV:  {iv.hex()}")

    manifest_path = os.path.join(output_dir, "manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"\n[+] Manifest saved: {manifest_path}")
    return manifest


def encrypt_stages_chained(stage_files: list[str],
                           output_dir: str) -> dict:
    """
    Encrypt stages theo chuỗi (chain):
    - Stage N chứa key để decrypt stage N+1
    - Chỉ cần key của stage 0 để unlock toàn bộ

    Giống cách Kazuar v3 loader hoạt động:
    Stage 0 (native) decrypt Stage 1 (.NET) → Stage 1 decrypt Stage 2 (payload)
    """
    os.makedirs(output_dir, exist_ok=True)
    stages_data = []

    for stage_file in stage_files:
        with open(stage_file, "rb") as f:
            stages_data.append(f.read())

    keys = []
    ivs = []
    for _ in stages_data:
        keys.append(gen_random_key())
        ivs.append(gen_random_iv())

    # Encrypt từ stage cuối → stage đầu
    # Mỗi stage (trừ cuối) sẽ chứa key+iv của stage tiếp theo
    encrypted_stages = [None] * len(stages_data)

    for i in range(len(stages_data) - 1, -1, -1):
        payload = stages_data[i]

        if i < len(stages_data) - 1:
            # Embed key+iv của stage tiếp theo vào cuối payload hiện tại
            next_key_iv = keys[i + 1] + ivs[i + 1]  # 48 bytes
            payload = payload + struct.pack("<I", len(stages_data[i])) + next_key_iv

        encrypted, _, _ = encrypt_stage(payload, key=keys[i], iv=ivs[i])
        encrypted_stages[i] = encrypted

        stage_name = f"stage_{i}.enc"
        stage_path = os.path.join(output_dir, stage_name)
        with open(stage_path, "wb") as f:
            f.write(encrypted)

        print(f"[+] Stage {i}: {os.path.basename(stage_files[i])} "
              f"({len(stages_data[i])} bytes) -> chained")

    manifest = {
        "version": 1,
        "mode": "chained",
        "entry_key": keys[0].hex(),
        "entry_iv": ivs[0].hex(),
        "stages": [
            {
                "index": i,
                "original_name": os.path.basename(stage_files[i]),
                "encrypted_file": f"stage_{i}.enc",
            }
            for i in range(len(stages_data))
        ]
    }

    manifest_path = os.path.join(output_dir, "manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)

    print(f"\n[+] Chain encrypted. Entry key: {keys[0].hex()[:16]}...")
    print(f"[+] Manifest saved: {manifest_path}")
    return manifest


def decrypt_stages(input_dir: str, output_dir: str) -> None:
    """Decrypt tất cả stages từ manifest."""
    manifest_path = os.path.join(input_dir, "manifest.json")
    with open(manifest_path, "r") as f:
        manifest = json.load(f)

    os.makedirs(output_dir, exist_ok=True)
    mode = manifest["mode"]

    if mode == "independent":
        for stage_info in manifest["stages"]:
            stage_path = os.path.join(input_dir, stage_info["encrypted_file"])
            with open(stage_path, "rb") as f:
                stage_data = f.read()

            key = bytes.fromhex(stage_info["key"])
            iv = bytes.fromhex(stage_info["iv"])
            decrypted = decrypt_stage(stage_data, key, iv)

            # Verify integrity
            actual_hash = hashlib.sha256(decrypted).hexdigest()
            if actual_hash != stage_info["sha256"]:
                print(f"[!] Stage {stage_info['index']}: integrity check FAILED")
            else:
                print(f"[+] Stage {stage_info['index']}: integrity OK")

            out_path = os.path.join(output_dir, stage_info["original_name"])
            with open(out_path, "wb") as f:
                f.write(decrypted)
            print(f"    Saved: {out_path}")

    elif mode == "chained":
        key = bytes.fromhex(manifest["entry_key"])
        iv = bytes.fromhex(manifest["entry_iv"])

        for i, stage_info in enumerate(manifest["stages"]):
            stage_path = os.path.join(input_dir, stage_info["encrypted_file"])
            with open(stage_path, "rb") as f:
                stage_data = f.read()

            decrypted = decrypt_stage(stage_data, key, iv)

            if i < len(manifest["stages"]) - 1:
                # Extract embedded key+iv for next stage
                original_size = struct.unpack("<I", decrypted[-(48 + 4):-48])[0]
                next_key_iv = decrypted[-48:]
                key = next_key_iv[:32]
                iv = next_key_iv[32:]
                decrypted = decrypted[:original_size]

            out_path = os.path.join(output_dir, stage_info["original_name"])
            with open(out_path, "wb") as f:
                f.write(decrypted)
            print(f"[+] Stage {i}: decrypted -> {out_path} ({len(decrypted)} bytes)")


def encrypt_stage_with_xor_layer(plaintext: bytes) -> tuple[bytes, bytes, bytes, int, int, int]:
    """
    Encrypt stage với 2 lớp (giống Kazuar v3 thực tế):
    Lớp 1: Native XOR (three-key) — che giấu
    Lớp 2: AES-256-CBC — mã hóa thực sự
    """
    aes_key = gen_random_key()
    aes_iv = gen_random_iv()

    # Lớp 2: AES encrypt
    aes_encrypted, _, _ = encrypt_stage(plaintext, key=aes_key, iv=aes_iv)

    # Lớp 1: Native XOR wrap
    xor_k1 = struct.unpack("<B", os.urandom(1))[0]
    xor_k2 = struct.unpack("<B", os.urandom(1))[0]
    xor_k3 = struct.unpack("<B", os.urandom(1))[0]
    xor_wrapped = native_xor_three_key(aes_encrypted, xor_k1, xor_k2, xor_k3)

    return xor_wrapped, aes_key, aes_iv, xor_k1, xor_k2, xor_k3


def main():
    parser = argparse.ArgumentParser(
        description="Kazuar v3 Stage Encryptor — Random key per stage",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Ví dụ:
  # Encrypt nhiều stage độc lập (mỗi stage key riêng):
  python stage_encryptor.py encrypt -i s1.bin s2.bin s3.bin -o encrypted/

  # Encrypt theo chuỗi (stage 0 chứa key của stage 1, ...):
  python stage_encryptor.py encrypt -i s1.bin s2.bin s3.bin -o encrypted/ --chain

  # Decrypt tất cả:
  python stage_encryptor.py decrypt -i encrypted/ -o decrypted/"""
    )

    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt")
    enc.add_argument("-i", "--input", nargs="+", required=True,
                     help="Các file stage cần encrypt")
    enc.add_argument("-o", "--output", required=True,
                     help="Thư mục output")
    enc.add_argument("--chain", action="store_true",
                     help="Encrypt theo chuỗi (key stage N+1 nằm trong stage N)")

    dec = sub.add_parser("decrypt")
    dec.add_argument("-i", "--input", required=True,
                     help="Thư mục chứa stages đã encrypt + manifest.json")
    dec.add_argument("-o", "--output", required=True,
                     help="Thư mục output")

    args = parser.parse_args()

    if args.command == "encrypt":
        for f in args.input:
            if not os.path.isfile(f):
                print(f"[!] Không tìm thấy: {f}")
                sys.exit(1)

        if args.chain:
            encrypt_stages_chained(args.input, args.output)
        else:
            encrypt_stages_independent(args.input, args.output)

    elif args.command == "decrypt":
        decrypt_stages(args.input, args.output)


if __name__ == "__main__":
    main()
