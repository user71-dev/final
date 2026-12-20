#pragma once
#pragma once

#include <windows.h>
#include <exdisp.h>
#include <oleauto.h>
#include <stdio.h>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

// Helper Functions
LPCSTR GetTypeKindName(TYPEKIND kind);
VOID TraceCOMCall(LPCSTR stepName, IDispatch* pTarget);