// com_activate.c — COM Class Activation
#include "global.h"

#ifdef ENABLE_COM_ACTIVATE

static const WCHAR* g_wszKazuarCLSIDs[] = {
    L"{D6BCEDD7-8E53-4769-9826-24954C975AAC}",
    L"{045CE7DB-2160-4067-BB86-0D54E20FA95D}",
    L"{5806CA31-7A57-4125-AC69-4D597BD5FE38}"
};

BOOL ActivateCOMClasses(void) {
    BOOL bSuccess = FALSE;

    for (int i = 0; i < 3; i++) {
        CLSID clsid;
        HRESULT hr = CLSIDFromString(g_wszKazuarCLSIDs[i], &clsid);
        if (FAILED(hr)) continue;

        IUnknown* pUnk = NULL;
        hr = CoCreateInstance(&clsid, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (LPVOID*)&pUnk);

        CHAR msg[256];
        if (SUCCEEDED(hr)) {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE, "[COM-Activate] CLSID %d activated", i);
            DebugLog(msg);
            if (pUnk) pUnk->lpVtbl->Release(pUnk);
            bSuccess = TRUE;
        } else {
            _snprintf_s(msg, sizeof(msg), _TRUNCATE, "[COM-Activate] CLSID %d failed (0x%08X)", i, hr);
            DebugLog(msg);
        }
    }

    DebugLog("[COM-Activate] Stage 1 -> Stage 2 handoff (simulation stops here)");
    return bSuccess;
}

#endif
