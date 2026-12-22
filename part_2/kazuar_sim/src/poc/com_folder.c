// com_folder.c — COM-based Folder Creation via Shell Window
// Source: https://github.com/TheEnergyStory/ShellWindowComFolderCreate
// License: BSD-3-Clause
#include "global.h"

#ifdef ENABLE_COM_FOLDER

static HRESULT DispatchGet(IDispatch* pDisp, LPCWSTR wszName, VARIANT* pArgs, UINT cArgs, VARIANT* pResult) {
    DISPID dispid;
    OLECHAR* name = (OLECHAR*)wszName;
    HRESULT hr = pDisp->lpVtbl->GetIDsOfNames(pDisp, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &dispid);
    if (FAILED(hr)) return hr;

    DISPPARAMS params = { pArgs, NULL, cArgs, 0 };
    WORD wFlags = (cArgs > 0) ? DISPATCH_METHOD : DISPATCH_PROPERTYGET;
    return pDisp->lpVtbl->Invoke(pDisp, dispid, &IID_NULL, LOCALE_USER_DEFAULT, wFlags, &params, pResult, NULL, NULL);
}

BOOL CreateFolderViaCOM(LPCWSTR wszNamespace, LPCWSTR wszFolderName) {
    HRESULT hr;
    IShellWindows* pSW = NULL;
    VARIANT vExp, vDoc, vApp, vFolder;
    VariantInit(&vExp); VariantInit(&vDoc); VariantInit(&vApp); VariantInit(&vFolder);

    CHAR msg[256];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "[COM-Folder]   Creating \"%ls\" in \"%ls\"", wszFolderName, wszNamespace);
    DebugLog(msg);

    CoInitialize(NULL);

    DebugLog("[COM-Folder]     CoCreateInstance(ShellWindows, LOCAL_SERVER)...");
    hr = CoCreateInstance(&CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows, (LPVOID*)&pSW);
    if (FAILED(hr)) {
        _snprintf_s(msg, sizeof(msg), _TRUNCATE,
            "[COM-Folder]     FAILED: ShellWindows (0x%08X)", hr);
        DebugLog(msg);
        goto cleanup;
    }
    DebugLog("[COM-Folder]     ShellWindows OK -> got explorer.exe shell");

    DebugLog("[COM-Folder]     Item(0) -> Document -> Application -> NameSpace...");
    VARIANT vIdx; vIdx.vt = VT_I4; vIdx.lVal = 0;
    hr = DispatchGet((IDispatch*)pSW, L"Item", &vIdx, 1, &vExp);
    if (FAILED(hr) || vExp.vt != VT_DISPATCH) {
        DebugLog("[COM-Folder]     FAILED: Item(0)");
        goto cleanup;
    }

    hr = DispatchGet(vExp.pdispVal, L"Document", NULL, 0, &vDoc);
    if (FAILED(hr) || vDoc.vt != VT_DISPATCH) {
        DebugLog("[COM-Folder]     FAILED: Document");
        goto cleanup;
    }

    hr = DispatchGet(vDoc.pdispVal, L"Application", NULL, 0, &vApp);
    if (FAILED(hr) || vApp.vt != VT_DISPATCH) {
        DebugLog("[COM-Folder]     FAILED: Application");
        goto cleanup;
    }

    VARIANT vPath; vPath.vt = VT_BSTR; vPath.bstrVal = SysAllocString(wszNamespace);
    hr = DispatchGet(vApp.pdispVal, L"NameSpace", &vPath, 1, &vFolder);
    SysFreeString(vPath.bstrVal);
    if (FAILED(hr) || vFolder.vt != VT_DISPATCH) {
        DebugLog("[COM-Folder]     FAILED: NameSpace");
        goto cleanup;
    }

    VARIANT vName; vName.vt = VT_BSTR; vName.bstrVal = SysAllocString(wszFolderName);
    DISPID dispid;
    OLECHAR* szMember = L"NewFolder";
    hr = vFolder.pdispVal->lpVtbl->GetIDsOfNames(vFolder.pdispVal, &IID_NULL, &szMember, 1, LOCALE_USER_DEFAULT, &dispid);
    if (SUCCEEDED(hr)) {
        DISPPARAMS p = { &vName, NULL, 1, 0 };
        hr = vFolder.pdispVal->lpVtbl->Invoke(vFolder.pdispVal, dispid, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &p, NULL, NULL, NULL);
    }
    SysFreeString(vName.bstrVal);

cleanup:
    VariantClear(&vFolder); VariantClear(&vApp); VariantClear(&vDoc); VariantClear(&vExp);
    if (pSW) pSW->lpVtbl->Release(pSW);
    CoUninitialize();

    if (SUCCEEDED(hr)) {
        DebugLog("[COM-Folder]     Folder created OK (via explorer.exe)");
        return TRUE;
    }
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "[COM-Folder]     Folder creation FAILED (0x%08X)", hr);
    DebugLog(msg);
    return FALSE;
}

#endif
