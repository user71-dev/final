#include <windows.h>
#include <stdio.h>
#include <amsi.h>

#pragma comment(lib, "amsi.lib")
#pragma comment(lib, "dbghelp.lib")

// NT API Function Definitions
typedef NTSTATUS(NTAPI* PFN_NtTraceControl)(
    ULONG  uFunctionCode,
    PVOID  pInBuffer,
    ULONG  uInBufferLen,
    PVOID  pOutBuffer,
    ULONG  uOutBufferLen,
    ULONG* puReturnSize
    );

typedef NTSTATUS(NTAPI* PFN_NtContinue)(
    PCONTEXT pContextRecord,
    BOOLEAN  bTestAlert
    );

// Global Pointers
extern PVOID g_pNtTraceControl;
extern PVOID g_pAmsiScanBuffer;

// Utility Function
LPCSTR GetAmsiResultString(AMSI_RESULT eResult);