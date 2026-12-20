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

    CLSID clsid;
    CLSIDFromString(L"{00000566-0000-0010-8000-00AA006D2EA4}", &clsid);
    hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (LPVOID*)&pStream);
    if (FAILED(hr)) { DebugLog("[-] ADODB CoCreateInstance failed"); return FALSE; }

    DispatchPutI4(pStream, L"Type", 1);  // adTypeBinary
    DispatchPutI4(pStream, L"Mode", 3);  // adModeReadWrite

    hr = DispatchCall(pStream, L"Open", NULL, 0);
    if (FAILED(hr)) { DebugLog("[-] ADODB Open failed"); goto cleanup; }

    // Write binary data
    SAFEARRAYBOUND bound = { cbData, 0 };
    SAFEARRAY* psa = SafeArrayCreate(VT_UI1, 1, &bound);
    BYTE* pBuf = NULL;
    SafeArrayAccessData(psa, (void**)&pBuf);
    memcpy(pBuf, pData, cbData);
    SafeArrayUnaccessData(psa);

    VARIANT vData; vData.vt = VT_ARRAY | VT_UI1; vData.parray = psa;
    hr = DispatchCall(pStream, L"Write", &vData, 1);
    SafeArrayDestroy(psa);
    if (FAILED(hr)) { DebugLog("[-] ADODB Write failed"); goto cleanup; }

    // SaveToFile
    VARIANT args[2];
    args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(wszFilePath);
    args[0].vt = VT_I4;   args[0].lVal = 2;
    hr = DispatchCall(pStream, L"SaveToFile", args, 2);
    SysFreeString(args[1].bstrVal);
    if (FAILED(hr)) { DebugLog("[-] ADODB SaveToFile failed"); goto cleanup; }

    DispatchCall(pStream, L"Close", NULL, 0);
    DebugLog("[ADODB] File written");

cleanup:
    if (pStream) pStream->lpVtbl->Release(pStream);
    return SUCCEEDED(hr);
}

#endif
