#pragma once

#include <windows.h>
#include <stdio.h>
#include <dbghelp.h>

#pragma comment(lib, "dbghelp.lib")

// Global Variables
extern LPVOID    g_lpSavedBytes;
extern UINT_PTR  g_pReturnLoadLibrary;
extern UINT_PTR  g_pTargetAddress;
extern UINT_PTR  g_pNearTargetAddress;

// Assembly Function
extern VOID TargetFunction();

// Logging Functions
VOID DebugLog(LPCSTR lpMessage);
VOID DebugLogEx(LPCSTR lpMessage, BOOL bPrintError);

// Core Functions (Hooking & Memory Logic)
UINT_PTR GetLoadLibraryReturnAddress();
LPVOID SaveOriginalBytes(LPCVOID lpAddress, SIZE_T cbSize);
LPVOID SearchTargetAddress(LPCVOID lpStartAddress);
BOOL   HookAtAddress(LPVOID lpAddressToPatch, LPVOID pTargetAddress);
BOOL   UnhookAtAddress(LPCVOID lpSavedBytes, LPVOID lpAddressToPatch, SIZE_T cbSize);
VOID   MainRedirectTargetFunction();