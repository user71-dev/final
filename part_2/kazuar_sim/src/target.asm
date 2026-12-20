; target.asm — TargetFunction for LoadLibrary Control Flow Redirection
; Source: https://github.com/TheEnergyStory/LoadLibraryControlFlowRedirection
; License: BSD-3-Clause
;
; On first call: captures its own address (g_pNearTargetAddress)
; On second call (after hook triggers): unhooks + calls MainRedirectTargetFunction

extern g_pReturnLoadLibrary : QWORD
extern g_lpSavedBytes : QWORD

extern UnhookAtAddress : proc
extern MainRedirectTargetFunction : proc

.data

    public g_pNearTargetAddress
    g_pNearTargetAddress QWORD 0

.code

TargetFunction PROC
    push rbp
    mov rbp, rsp
    sub rsp, 20h
    mov rax, g_lpSavedBytes
    test rax, rax
    jz get_near_target_address
    mov rax, g_pReturnLoadLibrary
    test rax, rax
    jnz target_address
get_near_target_address:
    push rax
    call next_instr
next_instr:
    pop rax
    mov g_pNearTargetAddress, rax
    pop rax
    jmp epilogue
target_address:
    push rax
    push rsi
    sub rsp, 8
    push r8
    push r9
    sub rsp, 20h
    mov rdx, g_pReturnLoadLibrary
    mov rax, g_lpSavedBytes
    mov r8d, 0Dh
    mov rcx, rax
    call UnhookAtAddress
    call MainRedirectTargetFunction
    mov rax, g_pReturnLoadLibrary
    add rsp, 20h
    mov rax, rax
    pop r9
    pop r8
    add rsp, 8
    pop rsi
    mov [rsp+8h], rax
    pop rax
    ret
epilogue:
    add rsp, 20h
    pop rbp
    ret
TargetFunction ENDP

END
