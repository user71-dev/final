// logger.c — Debug logging to file + OutputDebugString
#include "global.h"

static HANDLE g_hLogFile = INVALID_HANDLE_VALUE;
static BOOL   g_bLogInit = FALSE;

HINSTANCE g_hDllInstance = NULL;

static void InitLogFile(void) {
    if (g_bLogInit) return;
    g_bLogInit = TRUE;

    WCHAR dllPath[MAX_PATH];
    if (g_hDllInstance)
        GetModuleFileNameW(g_hDllInstance, dllPath, MAX_PATH);
    else
        GetModuleFileNameW(NULL, dllPath, MAX_PATH);

    WCHAR* slash = wcsrchr(dllPath, L'\\');
    if (slash) wcscpy_s(slash + 1, MAX_PATH - (slash - dllPath + 1), L"kazuar_sim.log");

    g_hLogFile = CreateFileW(dllPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_hLogFile != INVALID_HANDLE_VALUE) {
        const char header[] = "====== Kazuar v3 Loader Simulation Log ======\r\n";
        DWORD w;
        WriteFile(g_hLogFile, header, (DWORD)strlen(header), &w, NULL);
    }
}

VOID DebugLogEx(LPCSTR lpMessage, BOOL bPrintError) {
    InitLogFile();

    SYSTEMTIME st;
    GetLocalTime(&st);

    CHAR line[1024];
    if (bPrintError) {
        DWORD err = GetLastError();
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%02d:%02d:%02d.%03d] %s (Error: %lu)\r\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            lpMessage, err);
    } else {
        _snprintf_s(line, sizeof(line), _TRUNCATE,
            "[%02d:%02d:%02d.%03d] %s\r\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
            lpMessage);
    }

    OutputDebugStringA(line);

    if (g_hLogFile != INVALID_HANDLE_VALUE) {
        DWORD w;
        WriteFile(g_hLogFile, line, (DWORD)strlen(line), &w, NULL);
        FlushFileBuffers(g_hLogFile);
    }
}

VOID DebugLog(LPCSTR lpMessage) {
    DebugLogEx(lpMessage, FALSE);
}

VOID DebugLogW(LPCWSTR lpMessage) {
    CHAR buf[512];
    WideCharToMultiByte(CP_UTF8, 0, lpMessage, -1, buf, sizeof(buf), NULL, NULL);
    DebugLog(buf);
}

VOID CloseLogFile(void) {
    if (g_hLogFile != INVALID_HANDLE_VALUE) {
        DebugLog("====== Log closed ======");
        CloseHandle(g_hLogFile);
        g_hLogFile = INVALID_HANDLE_VALUE;
    }
}
