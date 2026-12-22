// com_activate.c — COM Class Activation
#include "global.h"

#ifdef ENABLE_COM_ACTIVATE

static const WCHAR* g_wszKazuarCLSIDs[] = {
    L"{D6BCEDD7-8E53-4769-9826-24954C975AAC}",
    L"{045CE7DB-2160-4067-BB86-0D54E20FA95D}",
    L"{5806CA31-7A57-4125-AC69-4D597BD5FE38}"
};

BOOL ActivateCOMClasses(void) {
    DebugLog("[COM-Activate] --- ActivateCOMClasses ---");
    DebugLog("[COM-Activate]   Activating 3 CLSIDs via CoCreateInstance(CLSCTX_LOCAL_SERVER)");
    DebugLog("[COM-Activate]   This triggers dllhost.exe to load the .NET assembly");
    BOOL bSuccess = FALSE;

    for (int i = 0; i < 3; i++) {
        CHAR msg[256];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[COM-Activate]   [%d/3] CLSIDFromString(%ls)...", i + 1, g_wszKazuarCLSIDs[i]);
        DebugLog(msg);

        CLSID clsid;
        HRESULT hr = CLSIDFromString(g_wszKazuarCLSIDs[i], &clsid);
        if (FAILED(hr)) {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[COM-Activate]   [%d/3] FAILED: CLSIDFromString (0x%08X)", i + 1, hr);
            DebugLog(msg);
            continue;
        }

        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[COM-Activate]   [%d/3] CoCreateInstance(LOCAL_SERVER)...", i + 1);
        DebugLog(msg);

        IUnknown* pUnk = NULL;
        hr = CoCreateInstance(&clsid, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (LPVOID*)&pUnk);

        if (SUCCEEDED(hr)) {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[COM-Activate]   [%d/3] SUCCESS: activated (dllhost.exe loaded assembly)", i + 1);
            DebugLog(msg);
            if (pUnk) pUnk->lpVtbl->Release(pUnk);
            bSuccess = TRUE;
        } else {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE,
                "[COM-Activate]   [%d/3] FAILED: 0x%08X (expected if no real .NET assembly)", i + 1, hr);
            DebugLog(msg);
        }
    }

    DebugLog("[COM-Activate]   Stage 1 -> Stage 2 handoff point (simulation stops here)");
    DebugLog("[COM-Activate] --- ActivateCOMClasses DONE ---");
    return bSuccess;
}

#endif
