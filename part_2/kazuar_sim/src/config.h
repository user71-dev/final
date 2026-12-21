#pragma once

// --- Core Stage 1 features (always enabled) ---
#define ENABLE_WMI_REGISTRY  // WMI StdRegProv registry writes (via wmiprvse.exe)
#define ENABLE_ADODB_WRITE  // ADODB.Stream file write (bypass file I/O hooks)
#define ENABLE_COM_ACTIVATE  // COM class activation (Stage 1 -> Stage 2 handoff)
#define ENABLE_DECRYPT_PAYLOAD  // AES-256-CBC payload decryption (seed-derived key/IV)

// --- Evasion features (toggleable) ---
#define ENABLE_ETW_BYPASS  // Patchless ETW bypass (HW breakpoint on NtTraceControl)
#define ENABLE_AMSI_BYPASS  // Patchless AMSI bypass (HW breakpoint on AmsiScanBuffer)
#define ENABLE_THREAD_SUSPEND  // Suspend other threads during hooking
#define ENABLE_COM_FOLDER  // COM Shell folder creation (explorer.exe creates folder)
#define ENABLE_CONTROL_FLOW_REDIRECT  // LoadLibrary return address hook (core sideloading technique)
