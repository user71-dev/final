// com_activate.c — COM Class Activation (Stage 1 → Stage 2 handoff)
// Kazuar activates the dropped .NET assembly via CoCreateInstance
// mscoree.dll loads the CLR → dllhost.exe COM surrogate runs Stage 2
// Blog CLSIDs: {D6BCEDD7-...}, {045CE7DB-...}, {5806CA31-...}
#include "global.h"

#ifdef ENABLE_COM_ACTIVATE

static const WCHAR* g_wszKazuarCLSIDs[] = {
    L"{D6BCEDD7-8E53-4769-9826-24954C975AAC}",
    L"{045CE7DB-2160-4067-BB86-0D54E20FA95D}",
    L"{5806CA31-7A57-4125-AC69-4D597BD5FE38}"
};

BOOL ActivateCOMClasses(void) {
    DebugLog("[COM-Activate] Attempting CoCreateInstance for registered CLSIDs");
    BOOL bSuccess = FALSE;

    for (int i = 0; i < 3; i++) {
        CLSID clsid;
        HRESULT hr = CLSIDFromString(g_wszKazuarCLSIDs[i], &clsid);
        if (FAILED(hr)) continue;

        IUnknown* pUnk = NULL;
        hr = CoCreateInstance(&clsid, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (LPVOID*)&pUnk);

        CHAR msg[256];
        if (SUCCEEDED(hr)) {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[COM-Activate] CLSID %d activated (CLR → dllhost.exe)", i);
            DebugLog(msg);
            if (pUnk) pUnk->lpVtbl->Release(pUnk);
            bSuccess = TRUE;
        } else {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[COM-Activate] CLSID %d activation failed (0x%08X) — expected in simulation", i, hr);
            DebugLog(msg);
        }
    }

    // In real Kazuar, activation triggers mscoree.dll → CLR → dllhost.exe
    // which calls EeseOleAscaUtcent(outDir, encryptedBytes, seed, flags)
    // We simulate up to this point but do NOT execute Stage 2
    DebugLog("[COM-Activate] Stage 1 → Stage 2 handoff point (simulation stops here)");
    return bSuccess;
}

#endif // ENABLE_COM_ACTIVATE
