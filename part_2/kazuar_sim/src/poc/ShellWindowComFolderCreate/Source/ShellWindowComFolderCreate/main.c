#include "global.h"


int main(int argc, char* argv[]) {
    if (argc < 3) {
        printf_s("Usage: %s <NamespacePath> <NewFolderName>\n", argv[0]);
        printf_s("Example: %s C:\\ MyTargetDir\\MySubDir\n", argv[0]);

        return 1;
    }

    WCHAR wNamespace[MAX_PATH], wFolderName[MAX_PATH];
    SIZE_T outSize;

    mbstowcs_s(&outSize, wNamespace, MAX_PATH, argv[1], _TRUNCATE);
    mbstowcs_s(&outSize, wFolderName, MAX_PATH, argv[2], _TRUNCATE);

    HRESULT hr = S_OK;
    IShellWindows* pSW = NULL;
    VARIANT vExp, vDoc, vApp, vFolder;

    VariantInit(&vExp);
    VariantInit(&vDoc);
    VariantInit(&vApp);
    VariantInit(&vFolder);

    CoInitialize(NULL);

    printf_s("1. Create ShellWindows instance\n");
    hr = CoCreateInstance(&CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &IID_IShellWindows, (LPVOID*)&pSW);

    if (SUCCEEDED(hr)) {
        TraceCOMCall("2. Call IShellWindows::Item(0)", (IDispatch*)pSW);
        DISPID dispid;
        OLECHAR* szMember = L"Item";

        hr = pSW->lpVtbl->GetIDsOfNames(pSW, &IID_NULL, &szMember, 1, LOCALE_USER_DEFAULT, &dispid);
        if (SUCCEEDED(hr)) {
            VARIANT vIdx; vIdx.vt = VT_I4; vIdx.lVal = 0;
            DISPPARAMS p = { &vIdx, NULL, 1, 0 };

            hr = pSW->lpVtbl->Invoke(pSW, dispid, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &p, &vExp, NULL, NULL);
        }
    }

    if (SUCCEEDED(hr) && vExp.vt == VT_DISPATCH) {
        TraceCOMCall("3. Get .Document property", vExp.pdispVal);
        DISPID dispid;
        OLECHAR* szMember = L"Document";

        hr = vExp.pdispVal->lpVtbl->GetIDsOfNames(vExp.pdispVal, &IID_NULL, &szMember, 1, LOCALE_USER_DEFAULT, &dispid);
        if (SUCCEEDED(hr)) {
            DISPPARAMS p = { NULL, NULL, 0, 0 };

            hr = vExp.pdispVal->lpVtbl->Invoke(vExp.pdispVal, dispid, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &p, &vDoc, NULL, NULL);
        }
    }

    if (SUCCEEDED(hr) && vDoc.vt == VT_DISPATCH) {
        TraceCOMCall("4. Get .Application property", vDoc.pdispVal);
        DISPID dispid;
        OLECHAR* szMember = L"Application";

        hr = vDoc.pdispVal->lpVtbl->GetIDsOfNames(vDoc.pdispVal, &IID_NULL, &szMember, 1, LOCALE_USER_DEFAULT, &dispid);
        if (SUCCEEDED(hr)) {
            DISPPARAMS p = { NULL, NULL, 0, 0 };

            hr = vDoc.pdispVal->lpVtbl->Invoke(vDoc.pdispVal, dispid, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &p, &vApp, NULL, NULL);
        }
    }

    if (SUCCEEDED(hr) && vApp.vt == VT_DISPATCH) {
        TraceCOMCall("5. Call NameSpace() method", vApp.pdispVal);
        DISPID dispid;
        OLECHAR* szMember = L"NameSpace";

        hr = vApp.pdispVal->lpVtbl->GetIDsOfNames(vApp.pdispVal, &IID_NULL, &szMember, 1, LOCALE_USER_DEFAULT, &dispid);
        if (SUCCEEDED(hr)) {
            VARIANT vPath; vPath.vt = VT_BSTR; vPath.bstrVal = SysAllocString(wNamespace);
            DISPPARAMS p = { &vPath, NULL, 1, 0 };

            hr = vApp.pdispVal->lpVtbl->Invoke(vApp.pdispVal, dispid, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &p, &vFolder, NULL, NULL);
            SysFreeString(vPath.bstrVal);
        }
    }

    if (SUCCEEDED(hr) && vFolder.vt == VT_DISPATCH) {
        TraceCOMCall("6. Call NewFolder() method", vFolder.pdispVal);
        DISPID dispid;
        OLECHAR* szMember = L"NewFolder";

        hr = vFolder.pdispVal->lpVtbl->GetIDsOfNames(vFolder.pdispVal, &IID_NULL, &szMember, 1, LOCALE_USER_DEFAULT, &dispid);
        if (SUCCEEDED(hr)) {
            VARIANT vName; vName.vt = VT_BSTR; vName.bstrVal = SysAllocString(wFolderName);
            DISPPARAMS p = { &vName, NULL, 1, 0 };

            hr = vFolder.pdispVal->lpVtbl->Invoke(vFolder.pdispVal, dispid, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &p, NULL, NULL, NULL);
            SysFreeString(vName.bstrVal);
        }
    }

    if (SUCCEEDED(hr)) {
        printf_s("[+] Directory has been successfully created at target path.\n");
    }
    else {
        printf_s("\n[-] Error: 0x%08X\n", hr);
    }

    VariantClear(&vFolder);
    VariantClear(&vApp);
    VariantClear(&vDoc);
    VariantClear(&vExp);

    if (pSW) pSW->lpVtbl->Release(pSW);
    CoUninitialize();

    return 0;
}