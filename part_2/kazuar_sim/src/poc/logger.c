// logger.c — Debug logging via OutputDebugString
// Source: https://github.com/TheEnergyStory/LoadLibraryControlFlowRedirection
// License: BSD-3-Clause
#include "global.h"

VOID DebugLogEx(LPCSTR lpMessage, BOOL bPrintError) {
    CHAR outputString[512];
    if (bPrintError) {
        DWORD error = GetLastError();
        _snprintf_s(outputString, sizeof(outputString), _TRUNCATE,
                     "%s (Error: %lu)", lpMessage, error);
    } else {
        _snprintf_s(outputString, sizeof(outputString), _TRUNCATE,
                     "%s", lpMessage);
    }
    OutputDebugStringA(outputString);
}

VOID DebugLog(LPCSTR lpMessage) {
    DebugLogEx(lpMessage, FALSE);
}
