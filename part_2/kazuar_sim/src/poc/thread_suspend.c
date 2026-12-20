// thread_suspend.c — Suspend all threads except current
// Technique: CreateToolhelp32Snapshot + SuspendThread
// Kazuar uses this to prevent race conditions during hooking
#include "global.h"

#ifdef ENABLE_THREAD_SUSPEND

#include <tlhelp32.h>

BOOL SuspendOtherThreads() {
    DWORD dwPid = GetCurrentProcessId();
    DWORD dwTid = GetCurrentThreadId();

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        DebugLog("[-] CreateToolhelp32Snapshot failed");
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
                }
            }
        } while (Thread32Next(hSnap, &te));
    }

    CloseHandle(hSnap);
    DebugLog("[+] Other threads suspended");
    return TRUE;
}

BOOL ResumeOtherThreads() {
    DWORD dwPid = GetCurrentProcessId();
    DWORD dwTid = GetCurrentThreadId();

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
                }
            }
        } while (Thread32Next(hSnap, &te));
    }

    CloseHandle(hSnap);
    DebugLog("[+] Other threads resumed");
    return TRUE;
}

#endif // ENABLE_THREAD_SUSPEND
