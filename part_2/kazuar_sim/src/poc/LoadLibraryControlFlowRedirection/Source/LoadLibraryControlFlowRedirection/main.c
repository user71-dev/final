#include "global.h"

LPVOID g_lpSavedBytes = NULL;
UINT_PTR g_pReturnLoadLibrary = 0;
UINT_PTR g_pTargetAddress = 0;
UINT_PTR g_pNearTargetAddress;


BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved)
{
    if (fdwReason == DLL_PROCESS_ATTACH)
    {
        DebugLog("1. Get address near target address");
        TargetFunction();

        DebugLog("2. Search for target address");
        g_pTargetAddress = SearchTargetAddress(g_pNearTargetAddress);
        if (!g_pTargetAddress) {
            DebugLog("[-] Failed to get target address in TargetFunction(). Stop execution...");
            return FALSE;
        }

        DebugLog("3. Get return address of LoadLibrary... call for hooking");
        g_pReturnLoadLibrary = GetLoadLibraryReturnAddress();
        if (!g_pReturnLoadLibrary) {
            DebugLog("[-] Failed to get return address of LoadLibrary... call. Stop execution...");
            return FALSE;
        }

        DebugLog("4. Save original bytes at return address of LoadLibrary... call");
        g_lpSavedBytes = SaveOriginalBytes(g_pReturnLoadLibrary, 13);
        if (!g_lpSavedBytes) {
            DebugLog("[-] Failed to save original bytes at return address of LoadLibrary... . Stop execution...");
            return FALSE;
        }

        DebugLog("5. Hook bytes at return address of LoadLibrary... call");
        if (!HookAtAddress(g_pReturnLoadLibrary, g_pTargetAddress)) {
            DebugLog("[-] Failed to hook bytes at return address of LoadLibrary... . Stop execution...");
            return FALSE;
        }

        // When control is returned to LoadLibrary..., it jumps back into the target address in TargetFunction() which
        // in turn calls the unhook function UnhookAtAddress() and the main redirect target function MainRedirectTargetFunction().
    }

    return TRUE;
}