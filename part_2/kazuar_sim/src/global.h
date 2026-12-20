// global.h — Kazuar v3 Loader Simulation
// Nguon: https://github.com/TheEnergyStory/
// License: BSD-3-Clause (tat ca 3 POC)
#pragma once

#include "config.h"
#include <windows.h>
#include <stdio.h>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

// ============================================================
// Logging (from LoadLibraryControlFlowRedirection/logger.c)
// ============================================================
VOID DebugLog(LPCSTR lpMessage);
VOID DebugLogEx(LPCSTR lpMessage, BOOL bPrintError);

// ============================================================
// Control Flow Redirection (from LoadLibraryControlFlowRedirection)
// ============================================================
#ifdef ENABLE_CONTROL_FLOW_REDIRECT
#include <dbghelp.h>
#pragma comment(lib, "dbghelp.lib")

extern LPVOID    g_lpSavedBytes;
extern UINT_PTR  g_pReturnLoadLibrary;
extern UINT_PTR  g_pTargetAddress;
extern UINT_PTR  g_pNearTargetAddress;

extern VOID TargetFunction();

UINT_PTR GetLoadLibraryReturnAddress();
LPVOID   SaveOriginalBytes(LPCVOID lpAddress, SIZE_T cbSize);
LPVOID   SearchTargetAddress(LPCVOID lpStartAddress);
BOOL     HookAtAddress(LPVOID lpAddressToPatch, LPVOID pTargetAddress);
BOOL     UnhookAtAddress(LPCVOID lpSavedBytes, LPVOID lpAddressToPatch, SIZE_T cbSize);
VOID     MainRedirectTargetFunction();
#endif

// ============================================================
// Patchless ETW/AMSI Bypass (from PatchlessEtwAndAmsiBypass)
// ============================================================
#if defined(ENABLE_ETW_BYPASS) || defined(ENABLE_AMSI_BYPASS)
typedef NTSTATUS(NTAPI* PFN_NtContinue)(PCONTEXT, BOOLEAN);

extern PVOID g_pNtTraceControl;
extern PVOID g_pAmsiScanBuffer;

BOOL SetupPatchlessBypass(BOOL bEtw, BOOL bAmsi);
#endif

// ============================================================
// Thread Suspension
// ============================================================
#ifdef ENABLE_THREAD_SUSPEND
BOOL SuspendOtherThreads();
BOOL ResumeOtherThreads();
#endif

// ============================================================
// COM Shell Folder Create (from ShellWindowComFolderCreate)
// ============================================================
#ifdef ENABLE_COM_FOLDER
#include <exdisp.h>
#include <oleauto.h>
BOOL CreateFolderViaCOM(LPCWSTR wszNamespace, LPCWSTR wszFolderName);
#endif

// ============================================================
// WMI Registry Operations (wmiprvse.exe writes registry)
// ============================================================
#ifdef ENABLE_WMI_REGISTRY
#include <wbemidl.h>
#pragma comment(lib, "wbemuuid.lib")
BOOL CopyADODBStreamRegistration(void);
BOOL RegisterCOMClass(LPCWSTR wszClsid, LPCWSTR wszAssemblyPath);
#endif

// ============================================================
// ADODB.Stream File Write (avoid CreateFile/WriteFile hooks)
// ============================================================
#ifdef ENABLE_ADODB_WRITE
BOOL WriteFileViaADODB(LPCWSTR wszFilePath, const BYTE* pData, DWORD cbData);
#endif

// ============================================================
// COM Class Activation (Stage 1 → Stage 2 handoff)
// ============================================================
#ifdef ENABLE_COM_ACTIVATE
BOOL ActivateCOMClasses(void);
#endif

// ============================================================
// Payload Decryption (AES-256-CBC, seed-derived key/IV)
// ============================================================
#ifdef ENABLE_DECRYPT_PAYLOAD
BOOL DecryptPayloadFile(LPCWSTR wszInputPath, BYTE** ppDecrypted, DWORD* pcbDecrypted);
void FreeDecryptedPayload(BYTE* pDecrypted);
#endif
