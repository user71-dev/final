// decrypt_payload.c — AES-256-CBC Payload Decryption
#include "global.h"

#ifdef ENABLE_DECRYPT_PAYLOAD

#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

#define SIM_SEED "2337973361"

static BOOL DeriveKeyAndIV(const char* seed, BYTE* pKey, DWORD cbKey, BYTE* pIV, DWORD cbIV) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    BOOL ok = FALSE;
    DWORD cbSeed = (DWORD)strlen(seed);

    DebugLog("[Decrypt]   Deriving Key = SHA-256(seed), IV = MD5(seed)");

    if (FAILED(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0))) {
        DebugLog("[Decrypt]   FAILED: BCryptOpenAlgorithmProvider(SHA256)");
        goto done;
    }
    if (FAILED(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) goto done;
    if (FAILED(BCryptHashData(hHash, (PUCHAR)seed, cbSeed, 0))) goto done;
    if (FAILED(BCryptFinishHash(hHash, pKey, cbKey, 0))) goto done;
    BCryptDestroyHash(hHash); hHash = NULL;
    BCryptCloseAlgorithmProvider(hAlg, 0); hAlg = NULL;
    DebugLog("[Decrypt]   SHA-256 Key derived (32 bytes)");

    if (FAILED(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_MD5_ALGORITHM, NULL, 0))) {
        DebugLog("[Decrypt]   FAILED: BCryptOpenAlgorithmProvider(MD5)");
        goto done;
    }
    if (FAILED(BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0))) goto done;
    if (FAILED(BCryptHashData(hHash, (PUCHAR)seed, cbSeed, 0))) goto done;
    if (FAILED(BCryptFinishHash(hHash, pIV, cbIV, 0))) goto done;
    DebugLog("[Decrypt]   MD5 IV derived (16 bytes)");
    ok = TRUE;

done:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

BOOL DecryptPayloadFile(LPCWSTR wszInputPath, BYTE** ppDecrypted, DWORD* pcbDecrypted) {
    *ppDecrypted = NULL;
    *pcbDecrypted = 0;

    DebugLog("[Decrypt] Opening encrypted payload file...");
    HANDLE hFile = CreateFileW(wszInputPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        DebugLogEx("[Decrypt] FAILED: CreateFileW (file not found?)", TRUE);
        return FALSE;
    }

    DWORD cbFile = GetFileSize(hFile, NULL);
    if (cbFile == INVALID_FILE_SIZE || cbFile == 0) {
        DebugLog("[Decrypt] FAILED: file empty or invalid size");
        CloseHandle(hFile);
        return FALSE;
    }

    CHAR sizeMsg[128];
    _snprintf_s(sizeMsg, sizeof(sizeMsg), _TRUNCATE,
        "[Decrypt] File size: %u bytes", cbFile);
    DebugLog(sizeMsg);

    BYTE* pEncrypted = (BYTE*)HeapAlloc(GetProcessHeap(), 0, cbFile);
    DWORD cbRead;
    ReadFile(hFile, pEncrypted, cbFile, &cbRead, NULL);
    CloseHandle(hFile);

    _snprintf_s(sizeMsg, sizeof(sizeMsg), _TRUNCATE,
        "[Decrypt] Read %u bytes into buffer, file closed", cbRead);
    DebugLog(sizeMsg);

    BYTE key[32], iv[16];
    if (!DeriveKeyAndIV(SIM_SEED, key, 32, iv, 16)) {
        DebugLog("[Decrypt] FAILED: Key/IV derivation");
        HeapFree(GetProcessHeap(), 0, pEncrypted);
        return FALSE;
    }

    DebugLog("[Decrypt] Setting up AES-256-CBC decryption...");
    BCRYPT_ALG_HANDLE hAes = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    BOOL ok = FALSE;

    if (FAILED(BCryptOpenAlgorithmProvider(&hAes, BCRYPT_AES_ALGORITHM, NULL, 0))) {
        DebugLog("[Decrypt] FAILED: BCryptOpenAlgorithmProvider(AES)");
        goto cleanup;
    }
    DebugLog("[Decrypt]   AES provider opened");

    if (FAILED(BCryptSetProperty(hAes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
                                  sizeof(BCRYPT_CHAIN_MODE_CBC), 0))) {
        DebugLog("[Decrypt] FAILED: BCryptSetProperty(CBC mode)");
        goto cleanup;
    }
    DebugLog("[Decrypt]   Chaining mode set to CBC");

    if (FAILED(BCryptGenerateSymmetricKey(hAes, &hKey, NULL, 0, key, 32, 0))) {
        DebugLog("[Decrypt] FAILED: BCryptGenerateSymmetricKey");
        goto cleanup;
    }
    DebugLog("[Decrypt]   Symmetric key generated (AES-256)");

    DWORD cbPlaintext = 0;
    BYTE ivCopy[16];
    memcpy(ivCopy, iv, 16);

    DebugLog("[Decrypt]   BCryptDecrypt pass 1: calculating output size...");
    if (FAILED(BCryptDecrypt(hKey, pEncrypted, cbFile, NULL, ivCopy, 16, NULL, 0, &cbPlaintext, BCRYPT_BLOCK_PADDING))) {
        DebugLog("[Decrypt] FAILED: BCryptDecrypt pass 1");
        goto cleanup;
    }

    _snprintf_s(sizeMsg, sizeof(sizeMsg), _TRUNCATE,
        "[Decrypt]   Plaintext size will be: %u bytes", cbPlaintext);
    DebugLog(sizeMsg);

    *ppDecrypted = (BYTE*)HeapAlloc(GetProcessHeap(), 0, cbPlaintext);
    memcpy(ivCopy, iv, 16);

    DebugLog("[Decrypt]   BCryptDecrypt pass 2: decrypting data...");
    if (FAILED(BCryptDecrypt(hKey, pEncrypted, cbFile, NULL, ivCopy, 16, *ppDecrypted, cbPlaintext, pcbDecrypted, BCRYPT_BLOCK_PADDING))) {
        DebugLog("[Decrypt] FAILED: BCryptDecrypt pass 2");
        HeapFree(GetProcessHeap(), 0, *ppDecrypted);
        *ppDecrypted = NULL;
        goto cleanup;
    }

    _snprintf_s(sizeMsg, sizeof(sizeMsg), _TRUNCATE,
        "[Decrypt] SUCCESS: %u bytes ciphertext -> %u bytes plaintext",
        cbFile, *pcbDecrypted);
    DebugLog(sizeMsg);
    ok = TRUE;

cleanup:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAes) BCryptCloseAlgorithmProvider(hAes, 0);
    HeapFree(GetProcessHeap(), 0, pEncrypted);
    return ok;
}

void FreeDecryptedPayload(BYTE* pDecrypted) {
    if (pDecrypted) HeapFree(GetProcessHeap(), 0, pDecrypted);
}

#endif
