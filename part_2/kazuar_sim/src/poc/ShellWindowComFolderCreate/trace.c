#include "global.h"


LPCSTR GetTypeKindName(TYPEKIND kind) {
    switch (kind) {
    case TKIND_INTERFACE:
        return "Interface (IID)";
    case TKIND_DISPATCH:
        return "Dispatch/Late-Binding (IID)";
    case TKIND_COCLASS:
        return "Component Class (CLSID)";
    default:
        return "Internal/Other";
    }
}

VOID TraceCOMCall(LPCSTR stepName, IDispatch* pTarget) {
    printf_s("%s\n", stepName);

    if (pTarget) {
        ITypeInfo* pTypeInfo = NULL;

        if (SUCCEEDED(pTarget->lpVtbl->GetTypeInfo(pTarget, 0, LOCALE_USER_DEFAULT, &pTypeInfo))) {
            TYPEATTR* pTypeAttr = NULL;
            BSTR bstrName = NULL;

            if (SUCCEEDED(pTypeInfo->lpVtbl->GetTypeAttr(pTypeInfo, &pTypeAttr))) {
                WCHAR szGuid[40];

                if (StringFromGUID2(&pTypeAttr->guid, szGuid, ARRAYSIZE(szGuid))) {
                    printf_s("[*]Target object ID: %ls\n", szGuid);
                }
                printf_s("\t[*]Target type: %s\n", GetTypeKindName(pTypeAttr->typekind));

                if (SUCCEEDED(pTypeInfo->lpVtbl->GetDocumentation(pTypeInfo, MEMBERID_NIL, &bstrName, NULL, NULL, NULL))) {
                    printf_s("\t[*]Target name: %ls\n", bstrName ? bstrName : L"Unknown");
                    SysFreeString(bstrName);
                }
                pTypeInfo->lpVtbl->ReleaseTypeAttr(pTypeInfo, pTypeAttr);
            }
            pTypeInfo->lpVtbl->Release(pTypeInfo);
        }
    }
    else {
        printf_s("\t[*]Target object: NULL -> Chain broken\n");
    }
}