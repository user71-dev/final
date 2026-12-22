"""Kazuar v3 — Encrypt payload (AES-256-CBC, seed-derived Key/IV)

Creates encrypted_payload.bin that the DLL's DecryptPayloadFile() can decrypt.
Same algorithm: Key = SHA-256(seed), IV = MD5(seed), AES-256-CBC with PKCS7 padding.

Usage:
  python encrypt.py                        # encrypt a test marker
  python encrypt.py --input some_file.bin  # encrypt a real file
  python encrypt.py --output build/encrypted_payload.bin
"""

import argparse
import hashlib
import os
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

SEED = b"2337973361"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def derive_key_iv(seed: bytes) -> tuple[bytes, bytes]:
    key = hashlib.sha256(seed).digest()      # 32 bytes
    iv  = hashlib.md5(seed).digest()          # 16 bytes
    return key, iv


def encrypt_aes256_cbc(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(padded) + enc.finalize()


def main():
    parser = argparse.ArgumentParser(description="Encrypt payload for Kazuar v3 simulation")
    parser.add_argument("--input", "-i", help="File to encrypt (default: test marker)")
    parser.add_argument("--output", "-o", default=os.path.join(SCRIPT_DIR, "build", "encrypted_payload.bin"),
                        help="Output path (default: build/encrypted_payload.bin)")
    args = parser.parse_args()

    key, iv = derive_key_iv(SEED)
    print(f"[*] Seed: {SEED.decode()}")
    print(f"[*] Key (SHA-256): {key.hex()}")
    print(f"[*] IV  (MD5):     {iv.hex()}")

    if args.input:
        with open(args.input, "rb") as f:
            plaintext = f.read()
        print(f"[*] Input: {args.input} ({len(plaintext)} bytes)")
    else:
        plaintext = b"KAZUAR_SIM_TEST_PAYLOAD_DECRYPTED_OK"
        print(f"[*] Input: test marker ({len(plaintext)} bytes)")

    ciphertext = encrypt_aes256_cbc(plaintext, key, iv)
    print(f"[*] Encrypted: {len(ciphertext)} bytes")

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "wb") as f:
        f.write(ciphertext)
    print(f"[+] Written: {args.output}")

    # Verify by decrypting
    from cryptography.hazmat.primitives.ciphers import Cipher as C2
    dec = C2(algorithms.AES(key), modes.CBC(iv)).decryptor()
    decrypted_padded = dec.update(ciphertext) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    decrypted = unpadder.update(decrypted_padded) + unpadder.finalize()
    assert decrypted == plaintext, "Verify FAILED!"
    print(f"[+] Verify OK: decrypt({len(ciphertext)}) -> {len(decrypted)} bytes")


if __name__ == "__main__":
    main()
