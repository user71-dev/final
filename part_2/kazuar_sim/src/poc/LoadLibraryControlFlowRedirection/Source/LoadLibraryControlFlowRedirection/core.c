#include "global.h"

typedef PVOID(__stdcall* PSYM_FUNCTION_TABLE_ACCESS64)(HANDLE, DWORD64);
typedef DWORD64(__stdcall* PSYM_GET_MODULE_BASE64)(HANDLE, DWORD64);
typedef struct {
    PSYM_FUNCTION_TABLE_ACCESS64 pSymFunctionTableAccess64;
    PSYM_GET_MODULE_BASE64 pSymGetModuleBase64;
} DbgHelpFunctions;


BOOL GetDbgHelpFunctionPointers(DbgHelpFunctions* outFuncs) {
    if (outFuncs == NULL) return 0;

    HMODULE hDbgHelp = LoadLibraryA("dbghelp.dll");
    if (hDbgHelp == NULL) {
        DebugLogEx("[-] Could not load dbghelp.dll", TRUE);
        return FALSE;
    }

    outFuncs->pSymFunctionTableAccess64 = (PSYM_FUNCTION_TABLE_ACCESS64)GetProcAddress(hDbgHelp, "SymFunctionTableAccess64");
    outFuncs->pSymGetModuleBase64 = (PSYM_GET_MODULE_BASE64)GetProcAddress(hDbgHelp, "SymGetModuleBase64");

    if (!outFuncs->pSymFunctionTableAccess64 || !outFuncs->pSymGetModuleBase64) {
        DebugLogEx("[-] Could not find function addresses in dbghelp.dll", TRUE);
        return FALSE;
    }

    return TRUE;
}

UINT_PTR GetLoadLibraryReturnAddress() {
    UINT_PTR result = 0;
    DbgHelpFunctions funcs;
    LPCSTR szLoadLibrary = "LoadLibrary";
    LPCSTR szLoadLibraries[] = { "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW" };

    HANDLE hProcess = GetCurrentProcess();
    HANDLE hCurrentThread = GetCurrentThread();

    DebugLog("[*] Resolving debug helper addresses...");
    if (!GetDbgHelpFunctionPointers(&funcs)) {
        DebugLog("[-] Failed to get addresses of SymFunctionTableAccess64 and SymGetModuleBase64.");
        return result;
    }
    DebugLog("[+] Resolved functions SymFunctionTableAccess64 and SymGetModuleBase64.");

    DebugLog("[*] Capturing execution context...");
    CONTEXT context = { 0 };
    context.ContextFlags = CONTEXT_FULL;
    RtlCaptureContext(&context);
    DebugLog("[+] RtlCaptureContext succeeded.");

    DebugLog("[*] Initializing symbol handler...");
    if (!SymInitialize(hProcess, NULL, TRUE)) {
        DebugLogEx("[-] SymInitialize failed.", TRUE);

        return result;
    }
    DebugLog("[+] SymInitialize succeeded.");

    STACKFRAME64 stackframe = { 0 };
    stackframe.AddrPC.Offset = context.Rip;
    stackframe.AddrPC.Mode = AddrModeFlat;
    stackframe.AddrFrame.Offset = context.Rsp;
    stackframe.AddrFrame.Mode = AddrModeFlat;
    stackframe.AddrStack.Offset = context.Rsp;
    stackframe.AddrStack.Mode = AddrModeFlat;

    BOOL fLoadLibrary = FALSE;
    BOOL fLoadLibraries = FALSE;

    DebugLog("[*] Walking the stack...");
    while (TRUE) {
        BOOL stackwalk = StackWalk64(
            IMAGE_FILE_MACHINE_AMD64,
            hProcess,
            hCurrentThread,
            &stackframe,
            &context,
            NULL,
            (void*)funcs.pSymFunctionTableAccess64,
            (void*)funcs.pSymGetModuleBase64,
            NULL);
        if (stackframe.AddrPC.Offset == 0) {
            DebugLog("[-] Null pointer (corrupted) found. Stop stack walking...");
            break;
        }

        CHAR buffer[sizeof(SYMBOL_INFO) + 256];
        PSYMBOL_INFO pSymbol = (PSYMBOL_INFO)buffer;
        pSymbol->SizeOfStruct = sizeof(SYMBOL_INFO);
        pSymbol->MaxNameLen = 255;

        DWORD64 displacement = 0;
        LPCSTR symbolName = "<Unknown>";

        if (SymFromAddr(hProcess, stackframe.AddrPC.Offset, &displacement, pSymbol)) {
            symbolName = pSymbol->Name;
        }

        // Use the return address of a single LoadLibrary... call when it's not contained in a LoadLibrary... call chain
        // Unclear when this is the case, maybe when certain security software is installed
        if (!strncmp(szLoadLibrary, symbolName, sizeof(szLoadLibrary))) {
            fLoadLibrary = TRUE;
        }
        if (!stackwalk)
        {
            if (fLoadLibrary) break;
        }

        // Use the return address when it's contained in a LoadLibrary... call chain (normal case)
        if (result) break;

        CHAR msg[512];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE, "[*] RetAddr: 0x%I64X -> Symbol: %s", stackframe.AddrReturn.Offset, symbolName);
        DebugLog(msg);

        for (int i = 0; i < 4; i++) {
            if (strcmp(symbolName, szLoadLibraries[i]) == 0) {
                DebugLog("[+] Found target LoadLibrary return address.");
                result = stackframe.AddrReturn.Offset;
                break;
            }
        }
    }

    if (result == 0) {
        DebugLog("[-] Finished stack walk. Target function was not found in trace.");
    }

    DebugLog("[*] Cleanup symbol handler...");
    if (!SymCleanup(hProcess)) {
        DebugLogEx("[-] SymCleanup failed.", TRUE);

        return result;
    }
    DebugLog("[+] SymCleanup succeeded.");

    return result;
}

LPVOID SaveOriginalBytes(LPCVOID lpAddress, SIZE_T cbSize) {
    LPVOID result = NULL;

    DebugLog("[*] Allocating temporary and final buffers...");
    LPVOID lpBufferFinal = malloc(cbSize);
    LPVOID lpBufferTemp = malloc(cbSize);

    if (lpBufferFinal == NULL || lpBufferTemp == NULL) {
        DebugLog("[-] Memory allocation for buffers failed.");
    }
    else {
        DebugLog("[*] Saving original bytes to temporary buffer...");
        errno_t error = memcpy_s(lpBufferTemp, cbSize, lpAddress, cbSize);

        if (error == 0) {
            DWORD dwOldProtect = 0;
            DWORD dwDummy = 0;

            if (VirtualProtect(lpBufferFinal, cbSize, PAGE_EXECUTE_READWRITE, &dwOldProtect)) {
                DebugLog("[*] Saving original bytes to final buffer...");
                error = memcpy_s(lpBufferFinal, cbSize, lpBufferTemp, cbSize);

                if (VirtualProtect(lpBufferFinal, cbSize, dwOldProtect, &dwDummy)) {
                    if (error == 0) {
                        DebugLog("[+] Successfully saved original bytes.");
                        result = lpBufferFinal;
                    }
                    else {
                        DebugLog("[-] Failed to copy bytes from temporary to final buffer.");
                    }
                }
                else {
                    DebugLog("[*] Failed to restore original protection flags of final buffer.");
                }
            }
            else {
                DebugLog("[-] Failed to change memory permissions (RWX) of final buffer.");
            }
        }
        else {
            DebugLog("[-] Failed to copy bytes to temporary buffer.");
        }
    }

    if (lpBufferTemp != NULL) {
        free(lpBufferTemp);
    }

    if (result == NULL) {
        if (lpBufferFinal != NULL) {
            free(lpBufferFinal);
        }
    }

    return result;
}

LPVOID SearchTargetAddress(LPCVOID lpStartAddress) {
    BYTE bBuffer[32];
    SIZE_T cbBufferSize = sizeof(bBuffer);

    DebugLog("[*] Making memory snapshot...");
    if (memcpy_s(bBuffer, cbBufferSize, lpStartAddress, cbBufferSize) != 0) {
        DebugLog("[-] Failed to create memory snapshot.");
        return NULL;
    }

    UINT_PTR uCurrentAddr = (UINT_PTR)lpStartAddress;
    BOOL bFound = FALSE;

    DebugLog("[*] Scanning memory snapshot for opcode sequence 0x50 0x56 (PUSH RAX, PUSH RSI)...");
    for (SIZE_T i = 0; i < cbBufferSize; i++) {
        if (bBuffer[i] == 0x50) {
            if (i + 1 < cbBufferSize) {
                if (bBuffer[i + 1] == 0x56) {
                    bFound = TRUE;
                    DebugLog("[+] Signature 0x50 0x56 found in snapshot.");
                    break;
                }
            }
        }
        uCurrentAddr += 1;
    }

    if (bFound) {
        CHAR msg[512];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE, "[*] Target address: 0x%I64X", uCurrentAddr);
        DebugLog(msg);
        return (LPVOID)uCurrentAddr;
    }

    DebugLog("[-] Opcode not present in memory snapshot.");
    return NULL;
}

BOOL HookAtAddress(LPVOID lpAddressToPatch, LPVOID pTargetAddress) {
    DWORD dwOldProtect;
    if (!VirtualProtect(lpAddressToPatch, 13, PAGE_EXECUTE_READWRITE, &dwOldProtect)) {
        DebugLog("[-] VirtualProtect failed at target address to change permissions (RWE).");
        return FALSE;
    }

    // Write MOV R10 opcode
    *(WORD*)((UINT_PTR)lpAddressToPatch) = 0xBA49;

    // Write the target address
    *(UINT_PTR*)((UINT_PTR)lpAddressToPatch + 2) = (UINT_PTR)g_pTargetAddress;

    // Write CALL R10 opcode
    *(BYTE*)((UINT_PTR)lpAddressToPatch + 10) = 0x41;
    *(BYTE*)((UINT_PTR)lpAddressToPatch + 11) = 0xFF;
    *(BYTE*)((UINT_PTR)lpAddressToPatch + 12) = 0xD2;

    DWORD dwDummy;
    if (!VirtualProtect(lpAddressToPatch, 13, dwOldProtect, &dwDummy)) {
        DebugLog("[-] VirtualProtect failed at target address to change permissions back (RE).");
        return FALSE;
    }

    DebugLog("[+] Successfully patched bytes at target address.");

    return TRUE;
}

BOOL UnhookAtAddress(LPCVOID lpSavedBytes, LPVOID lpAddressToPatch, SIZE_T cbSize) {
    BOOL bSuccess = FALSE;
    DWORD dwOldProtect = 0;
    DWORD dwDummy = 0;

    // Unclear why there is a temporary local buffer used to restore the original saved bytes.
    DebugLog("6. Unhook bytes at return address of LoadLibrary... call");
    LPVOID lpBufferTemp = malloc(cbSize);
    if (lpBufferTemp == NULL) {
        DebugLog("[-] Could not allocate temporary buffer.");
        return FALSE;
    }

    if (memcpy_s(lpBufferTemp, cbSize, lpSavedBytes, cbSize) != 0) {
        DebugLog("[-] Failed to copy saved bytes to temporary buffer.");
        free(lpBufferTemp);
        return FALSE;
    }

    if (VirtualProtect(lpAddressToPatch, cbSize, PAGE_EXECUTE_READWRITE, &dwOldProtect)) {
        errno_t err = memcpy_s(lpAddressToPatch, cbSize, lpBufferTemp, cbSize);

        if (err == 0) {
            if (VirtualProtect(lpAddressToPatch, cbSize, dwOldProtect, &dwDummy)) {
                DebugLog("[+] Successfully restored original saved bytes.");
                bSuccess = TRUE;
            }
            else {
                DebugLog("[-] Restored bytes, but failed to revert protection flags.");
            }
        }
        else {
            DebugLog("[-] Failed to copy bytes from temporary buffer to target address.");
            VirtualProtect(lpAddressToPatch, cbSize, dwOldProtect, &dwDummy);
        }
    }
    else {
        DebugLog("[-] VirtualProtect failed at target address to change permissions (RWE)");
    }

    free(lpBufferTemp);

    return bSuccess;
}

VOID MainRedirectTargetFunction() {
    // This is the essentially the main target function of the control flow redirection
    DebugLog("[!] Hello from main redirect function!");
}