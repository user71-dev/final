// adodb_stream.c — Write file via ADODB.Stream COM
#include "global.h"

#ifdef ENABLE_ADODB_WRITE

static HRESULT DispatchPutI4(IDispatch* p, LPCWSTR prop, LONG val) {
    DISPID id, putId = DISPID_PROPERTYPUT;
    OLECHAR* name = (OLECHAR*)prop;
    p->lpVtbl->GetIDsOfNames(p, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &id);
    VARIANT v; v.vt = VT_I4; v.lVal = val;
    DISPPARAMS dp = { &v, &putId, 1, 1 };
    return p->lpVtbl->Invoke(p, id, &IID_NULL, LOCALE_USER_DEFAULT,
                             DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
}

static HRESULT DispatchCall(IDispatch* p, LPCWSTR method, VARIANT* args, UINT cArgs) {
    DISPID id;
    OLECHAR* name = (OLECHAR*)method;
    HRESULT hr = p->lpVtbl->GetIDsOfNames(p, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp = { args, NULL, cArgs, 0 };
    return p->lpVtbl->Invoke(p, id, &IID_NULL, LOCALE_USER_DEFAULT,
                             DISPATCH_METHOD, &dp, NULL, NULL, NULL);
}

BOOL WriteFileViaADODB(LPCWSTR wszFilePath, const BYTE* pData, DWORD cbData) {
    HRESULT hr;
    IDispatch* pStream = NULL;

    DebugLog("[ADODB] --- WriteFileViaADODB ---");
    CHAR pathMsg[512];
    _snprintf_s(pathMsg, sizeof(pathMsg), _TRUNCATE,
        "[ADODB]   Target path: %ls", wszFilePath);
    DebugLog(pathMsg);
    _snprintf_s(pathMsg, sizeof(pathMsg), _TRUNCATE,
        "[ADODB]   Data size: %u bytes", cbData);
    DebugLog(pathMsg);

    DebugLog("[ADODB]   CLSIDFromString({00000566-...}) -> ADODB.Stream");
    CLSID clsid;
    CLSIDFromString(L"{00000566-0000-0010-8000-00AA006D2EA4}", &clsid);

    DebugLog("[ADODB]   CoCreateInstance(ADODB.Stream, INPROC_SERVER)...");
    hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (LPVOID*)&pStream);
    if (FAILED(hr)) {
        CHAR msg[128];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[ADODB]   FAILED: CoCreateInstance (0x%08X)", hr);
        DebugLog(msg);
        return FALSE;
    }
    DebugLog("[ADODB]   ADODB.Stream object created OK");

    DebugLog("[ADODB]   Set Type = 1 (adTypeBinary)");
    DispatchPutI4(pStream, L"Type", 1);
    DebugLog("[ADODB]   Set Mode = 3 (adModeReadWrite)");
    DispatchPutI4(pStream, L"Mode", 3);

    DebugLog("[ADODB]   Calling Open()...");
    hr = DispatchCall(pStream, L"Open", NULL, 0);
    if (FAILED(hr)) {
        CHAR msg[128];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[ADODB]   FAILED: Open() (0x%08X)", hr);
        DebugLog(msg);
        goto cleanup;
    }
    DebugLog("[ADODB]   Stream opened OK");

    DebugLog("[ADODB]   Creating SAFEARRAY for binary data...");
    SAFEARRAYBOUND bound = { cbData, 0 };
    SAFEARRAY* psa = SafeArrayCreate(VT_UI1, 1, &bound);
    BYTE* pBuf = NULL;
    SafeArrayAccessData(psa, (void**)&pBuf);
    memcpy(pBuf, pData, cbData);
    SafeArrayUnaccessData(psa);
    DebugLog("[ADODB]   SAFEARRAY ready, calling Write()...");

    VARIANT vData; vData.vt = VT_ARRAY | VT_UI1; vData.parray = psa;
    hr = DispatchCall(pStream, L"Write", &vData, 1);
    SafeArrayDestroy(psa);
    if (FAILED(hr)) {
        CHAR msg[128];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[ADODB]   FAILED: Write() (0x%08X)", hr);
        DebugLog(msg);
        goto cleanup;
    }
    DebugLog("[ADODB]   Write() OK — data in stream buffer");

    DebugLog("[ADODB]   Calling SaveToFile(adSaveCreateOverWrite)...");
    VARIANT args[2];
    args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(wszFilePath);
    args[0].vt = VT_I4;   args[0].lVal = 2;
    hr = DispatchCall(pStream, L"SaveToFile", args, 2);
    SysFreeString(args[1].bstrVal);
    if (FAILED(hr)) {
        CHAR msg[128];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[ADODB]   FAILED: SaveToFile() (0x%08X)", hr);
        DebugLog(msg);
        goto cleanup;
    }
    DebugLog("[ADODB]   SaveToFile() OK — file written to disk");

    DispatchCall(pStream, L"Close", NULL, 0);
    DebugLog("[ADODB]   Stream closed");

cleanup:
    if (pStream) pStream->lpVtbl->Release(pStream);
    DebugLog("[ADODB] --- WriteFileViaADODB DONE ---");
    return SUCCEEDED(hr);
}

#endif
