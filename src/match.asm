; Argus | 32-bit MASM | first exact match in a byte array
; ESI = data base, ECX = data length, EDI = pattern base, EDX = pattern length.
; EAX returns the first zero-based position, or -1. ECX and flags may change.
.686
.model flat, stdcall
option casemap:none
.code
FindPattern PROC
    push ebx
    push esi
    test edx, edx
    jz absent                  ; no empty patterns
    sub ecx, edx               ; ECX = last legal start
    jb absent                  ; pattern longer than data
    xor eax, eax               ; candidate offset starts at 0

candidate:
    push ecx                   ; save outer bound before using CL
    xor ebx, ebx               ; index within the pattern
compareByte:
    mov cl, [esi+ebx]
    cmp cl, [edi+ebx]
    jne advance
    inc ebx
    cmp ebx, edx
    jb compareByte
    pop ecx                    ; all bytes matched, keep EAX
    jmp finished

advance:
    pop ecx
    inc esi                    ; slide forward one byte
    inc eax
    cmp eax, ecx
    jbe candidate              ; include the last legal start
absent:
    mov eax, -1
finished:
    pop esi
    pop ebx
    ret
FindPattern ENDP
END

