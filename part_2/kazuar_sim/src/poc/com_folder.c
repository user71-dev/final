// com_folder.c — COM-based Folder Creation via Shell Window
// Source: https://github.com/TheEnergyStory/ShellWindowComFolderCreate
// License: BSD-3-Clause
// Technique: IShellWindows -> Item(0) -> Document -> Application -> NameSpace -> NewFolder
// The folder is created by explorer.exe, not by the calling process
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

    CoInitialize(NULL);

    DebugLog("[COM] 1. CoCreateInstance(CLSID_ShellWindows)");
    hr = CoCreateInstance(&CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows, (LPVOID*)&pSW);
    if (FAILED(hr)) goto cleanup;

    DebugLog("[COM] 2. IShellWindows::Item(0)");
    VARIANT vIdx; vIdx.vt = VT_I4; vIdx.lVal = 0;
    hr = DispatchGet((IDispatch*)pSW, L"Item", &vIdx, 1, &vExp);
    if (FAILED(hr) || vExp.vt != VT_DISPATCH) goto cleanup;

    DebugLog("[COM] 3. Get .Document");
    hr = DispatchGet(vExp.pdispVal, L"Document", NULL, 0, &vDoc);
    if (FAILED(hr) || vDoc.vt != VT_DISPATCH) goto cleanup;

    DebugLog("[COM] 4. Get .Application");
    hr = DispatchGet(vDoc.pdispVal, L"Application", NULL, 0, &vApp);
    if (FAILED(hr) || vApp.vt != VT_DISPATCH) goto cleanup;

    DebugLog("[COM] 5. NameSpace()");
    VARIANT vPath; vPath.vt = VT_BSTR; vPath.bstrVal = SysAllocString(wszNamespace);
    hr = DispatchGet(vApp.pdispVal, L"NameSpace", &vPath, 1, &vFolder);
    SysFreeString(vPath.bstrVal);
    if (FAILED(hr) || vFolder.vt != VT_DISPATCH) goto cleanup;

    DebugLog("[COM] 6. NewFolder()");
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
        DebugLog("[COM] Folder created successfully via explorer.exe");
        return TRUE;
    }
    DebugLog("[COM] Folder creation failed");
    return FALSE;
}

#endif // ENABLE_COM_FOLDER
