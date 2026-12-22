// wmi_registry.c — WMI-based Registry Operations
#include "global.h"

#ifdef ENABLE_WMI_REGISTRY

static HRESULT WmiExecMethod(IWbemServices* pSvc, LPCWSTR wszMethod,
    LONG hDefKey, LPCWSTR wszSubKey,
    LPCWSTR wszValueName, LPCWSTR wszValue)
{
    IWbemClassObject *pClass = NULL, *pDef = NULL, *pIn = NULL, *pOut = NULL;
    HRESULT hr;

    BSTR bstrClass  = SysAllocString(L"StdRegProv");
    BSTR bstrMethod = SysAllocString(wszMethod);

    hr = pSvc->lpVtbl->GetObject(pSvc, bstrClass, 0, NULL, &pClass, NULL);
    if (FAILED(hr)) goto done;
    hr = pClass->lpVtbl->GetMethod(pClass, bstrMethod, 0, &pDef, NULL);
    if (FAILED(hr)) goto done;
    hr = pDef->lpVtbl->SpawnInstance(pDef, 0, &pIn);
    if (FAILED(hr)) goto done;

    VARIANT v;
    v.vt = VT_I4; v.lVal = hDefKey;
    pIn->lpVtbl->Put(pIn, L"hDefKey", 0, &v, 0);

    v.vt = VT_BSTR; v.bstrVal = SysAllocString(wszSubKey);
    pIn->lpVtbl->Put(pIn, L"sSubKeyName", 0, &v, 0);
    SysFreeString(v.bstrVal);

    if (wszValueName) {
        v.bstrVal = SysAllocString(wszValueName);
        pIn->lpVtbl->Put(pIn, L"sValueName", 0, &v, 0);
        SysFreeString(v.bstrVal);
    }
    if (wszValue) {
        v.bstrVal = SysAllocString(wszValue);
        pIn->lpVtbl->Put(pIn, L"sValue", 0, &v, 0);
        SysFreeString(v.bstrVal);
    }

    hr = pSvc->lpVtbl->ExecMethod(pSvc, bstrClass, bstrMethod, 0, NULL, pIn, &pOut, NULL);

    CHAR msg[512];
    if (wszValueName && wszValue) {
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[WMI]   %ls(\"%ls\") = \"%ls\" -> %s",
            wszMethod, wszValueName, wszValue,
            SUCCEEDED(hr) ? "OK" : "FAILED");
    } else {
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[WMI]   %ls -> %s",
            wszMethod, SUCCEEDED(hr) ? "OK" : "FAILED");
    }
    DebugLog(msg);

done:
    SysFreeString(bstrMethod);
    SysFreeString(bstrClass);
    if (pOut) pOut->lpVtbl->Release(pOut);
    if (pIn)  pIn->lpVtbl->Release(pIn);
    if (pDef) pDef->lpVtbl->Release(pDef);
    if (pClass) pClass->lpVtbl->Release(pClass);
    return hr;
}

static IWbemServices* ConnectWmi64(void) {
    IWbemLocator* pLoc = NULL;
    IWbemServices* pSvc = NULL;
    IWbemContext* pCtx = NULL;
    HRESULT hr;

    DebugLog("[WMI]   CoCreateInstance(WbemLocator)...");
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWbemLocator, (LPVOID*)&pLoc);
    if (FAILED(hr)) {
        CHAR msg[128];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[WMI]   FAILED: CoCreateInstance WbemLocator (0x%08X)", hr);
        DebugLog(msg);
        return NULL;
    }
    DebugLog("[WMI]   WbemLocator created OK");

    DebugLog("[WMI]   Setting 64-bit registry view context...");
    hr = CoCreateInstance(&CLSID_WbemContext, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IWbemContext, (LPVOID*)&pCtx);
    if (SUCCEEDED(hr)) {
        VARIANT vArch; vArch.vt = VT_I4; vArch.lVal = 64;
        pCtx->lpVtbl->SetValue(pCtx, L"__ProviderArchitecture", 0, &vArch);
        pCtx->lpVtbl->SetValue(pCtx, L"__RequiredArchitecture", 0, &vArch);
        DebugLog("[WMI]   64-bit context set");
    }

    DebugLog("[WMI]   ConnectServer(ROOT\\DEFAULT) -> wmiprvse.exe...");
    BSTR ns = SysAllocString(L"ROOT\\DEFAULT");
    hr = pLoc->lpVtbl->ConnectServer(pLoc, ns, NULL, NULL, NULL, 0, NULL, pCtx, &pSvc);
    SysFreeString(ns);

    if (pCtx) pCtx->lpVtbl->Release(pCtx);
    pLoc->lpVtbl->Release(pLoc);
    if (FAILED(hr)) {
        CHAR msg[128];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[WMI]   FAILED: ConnectServer (0x%08X)", hr);
        DebugLog(msg);
        return NULL;
    }
    DebugLog("[WMI]   Connected to WMI namespace OK");

    DebugLog("[WMI]   CoSetProxyBlanket(IMPERSONATE)...");
    hr = CoSetProxyBlanket((IUnknown*)pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                           RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);
    if (FAILED(hr)) {
        DebugLog("[WMI]   FAILED: CoSetProxyBlanket");
        pSvc->lpVtbl->Release(pSvc);
        return NULL;
    }
    DebugLog("[WMI]   Proxy blanket set OK");

    return pSvc;
}

#define HKCU 0x80000001

BOOL CopyADODBStreamRegistration(void) {
    DebugLog("[WMI] --- CopyADODBStreamRegistration ---");
    DebugLog("[WMI]   Purpose: copy ADODB.Stream CLSID from HKCR to HKCU");
    DebugLog("[WMI]   CLSID: {00000566-0000-0010-8000-00AA006D2EA4}");

    IWbemServices* pSvc = ConnectWmi64();
    if (!pSvc) { DebugLog("[WMI]   ABORT: WMI connect failed"); return FALSE; }

    LPCWSTR key = L"Software\\Classes\\CLSID\\{00000566-0000-0010-8000-00AA006D2EA4}";
    LPCWSTR ips = L"Software\\Classes\\CLSID\\{00000566-0000-0010-8000-00AA006D2EA4}\\InprocServer32";

    DebugLog("[WMI]   Creating registry keys...");
    WmiExecMethod(pSvc, L"CreateKey", HKCU, key, NULL, NULL);
    WmiExecMethod(pSvc, L"CreateKey", HKCU, ips, NULL, NULL);
    DebugLog("[WMI]   Setting values...");
    WmiExecMethod(pSvc, L"SetStringValue", HKCU, key, L"", L"ADODB.Stream");
    WmiExecMethod(pSvc, L"SetStringValue", HKCU, ips, L"", L"msado15.dll");
    WmiExecMethod(pSvc, L"SetStringValue", HKCU, ips, L"ThreadingModel", L"Both");

    pSvc->lpVtbl->Release(pSvc);
    DebugLog("[WMI] --- CopyADODBStreamRegistration DONE ---");
    return TRUE;
}

BOOL RegisterCOMClass(LPCWSTR wszClsid, LPCWSTR wszAssemblyPath) {
    CHAR msg[512];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "[WMI] --- RegisterCOMClass(%ls) ---", wszClsid);
    DebugLog(msg);

    IWbemServices* pSvc = ConnectWmi64();
    if (!pSvc) { DebugLog("[WMI]   ABORT: WMI connect failed"); return FALSE; }

    WCHAR key[256], ips[280];
    _snwprintf_s(key, 256, _TRUNCATE, L"Software\\Classes\\CLSID\\%s", wszClsid);
    _snwprintf_s(ips, 280, _TRUNCATE, L"Software\\Classes\\CLSID\\%s\\InprocServer32", wszClsid);

    DebugLog("[WMI]   Creating CLSID key + InprocServer32...");
    WmiExecMethod(pSvc, L"CreateKey", HKCU, key, NULL, NULL);
    WmiExecMethod(pSvc, L"CreateKey", HKCU, ips, NULL, NULL);
    DebugLog("[WMI]   Setting InprocServer32 = mscoree.dll (CLR loader)");
    WmiExecMethod(pSvc, L"SetStringValue", HKCU, ips, L"", L"mscoree.dll");
    WmiExecMethod(pSvc, L"SetStringValue", HKCU, ips, L"ThreadingModel", L"Both");
    WmiExecMethod(pSvc, L"SetStringValue", HKCU, ips, L"CodeBase", wszAssemblyPath);
    WmiExecMethod(pSvc, L"SetStringValue", HKCU, ips, L"RuntimeVersion", L"v4.0.30319");

    pSvc->lpVtbl->Release(pSvc);
    DebugLog("[WMI] --- RegisterCOMClass DONE ---");
    return TRUE;
}

#endif
