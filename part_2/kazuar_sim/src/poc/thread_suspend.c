// thread_suspend.c — Suspend/Resume all threads except current
#include "global.h"

#ifdef ENABLE_THREAD_SUSPEND

#include <tlhelp32.h>

BOOL SuspendOtherThreads() {
    DWORD dwPid = GetCurrentProcessId();
    DWORD dwTid = GetCurrentThreadId();
    DWORD dwCount = 0;

    CHAR msg[128];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "[Thread] Suspending threads (PID=%lu, skip TID=%lu)", dwPid, dwTid);
    DebugLog(msg);

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        DebugLogEx("[Thread] FAILED: CreateToolhelp32Snapshot", TRUE);
        return FALSE;
    }

    THREADENTRY32 te = { .dwSize = sizeof(THREADENTRY32) };
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID == dwPid && te.th32ThreadID != dwTid) {
                HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (hThread) {
                    SuspendThread(hThread);
                    CloseHandle(hThread);
                    dwCount++;
                }
            }
        } while (Thread32Next(hSnap, &te));
    }

    CloseHandle(hSnap);
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "[Thread] Suspended %lu threads", dwCount);
    DebugLog(msg);
    return TRUE;
}

BOOL ResumeOtherThreads() {
    DWORD dwPid = GetCurrentProcessId();
    DWORD dwTid = GetCurrentThreadId();
    DWORD dwCount = 0;

    DebugLog("[Thread] Resuming threads...");

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return FALSE;

    THREADENTRY32 te = { .dwSize = sizeof(THREADENTRY32) };
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID == dwPid && te.th32ThreadID != dwTid) {
                HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                if (hThread) {
                    ResumeThread(hThread);
                    CloseHandle(hThread);
                    dwCount++;
                }
            }
        } while (Thread32Next(hSnap, &te));
    }

    CloseHandle(hSnap);
    CHAR msg[128];
    _snprintf_s(msg, sizeof(msg), _TRUNCATE,
        "[Thread] Resumed %lu threads", dwCount);
    DebugLog(msg);
    return TRUE;
}

#endif
