; ============================================================================
; isa_call.s — Calls, CALLX, callee-saved regs, stack frames, max depth 63
; Error codes: 0x1601..0x16FF
;
; Covers:
;   - Internal CALL (V0-V2 pc-hash reloc, V3 static PC-relative src=1)
;   - Passing all 5 arg registers (r1..r5) and returning in r0
;   - Callee-saved register preservation (r6, r7, r8, r9, r10) across calls
;   - CALLX indirect register call across all 3 SBPF encodings:
;       V0/V1: reg in imm | V2: reg in src | V3+: reg in dst
;   - Manual stack frame bump (r10 -= 64 / += 64 on V1/V2) vs automatic 4KB
;     stack frames (V0/V3)
;   - Exact maximum valid call depth recursion (reaching frame_cnt == 63!),
;     verifying per-frame stack isolation on unwind!
; ============================================================================

.text
; test_isa_call(r1 = max_extra_depth)
; When invoked from CMD_ISA_CALL (frame_cnt=1), caller passes r1=62 -> reaches 63!
; When invoked from CMD_ISA_ALL  (frame_cnt=2), caller passes r1=61 -> reaches 63!
test_isa_call:
    FRAME_PUSH 64
.if HAS_MANUAL_STACK
    .equ CALL_STK, 0
.else
    .equ CALL_STK, -64
.endif
    ; Save max_extra_depth on our stack frame
    stxdw [r10+CALL_STK], r1

    ; --- 1. Callee-saved register preservation + 5-arg passing ---
    lddw r6, 0x1111222233334444
    lddw r7, 0x5555666677778888
    lddw r8, 0x9999AAAABBBBCCCC
    lddw r9, 0xDDDDEEEEFFFF0001
    mov64 r1, 10
    mov64 r2, 20
    mov64 r3, 30
    mov64 r4, 40
    mov64 r5, 50
    ; Save r10 value in scratch slot to double check r10 preservation
    stxdw [r10+CALL_STK+8], r10
    call helper_clobber_and_sum

    ; Check r9 FIRST before EXPECT_EQ clobbers r9!
    lddw r1, 0xDDDDEEEEFFFF0001
    EXPECT_EQ_REG r9, r1, 0x1605
    ; Verify return value = 10+20+30+40+50 = 150
    EXPECT_EQ r0, 150, 0x1601
    ; Verify r6..r8 restored identically by VM shadow stack
    EXPECT_EQ r6, 0x1111222233334444, 0x1602
    EXPECT_EQ r7, 0x5555666677778888, 0x1603
    EXPECT_EQ r8, 0x9999AAAABBBBCCCC, 0x1604
    ; Verify r10 restored (r10 must be src_reg, never dst_reg in JEQ!)
    ldxdw r1, [r10+CALL_STK+8]
    EXPECT_EQ_REG r1, r10, 0x1606

    ; --- 2. CALLX via different registers (r1 and r6) ---
    lddw r1, helper_callx_target
    mov64 r2, 0x1234
    mov64 r3, 0x5678
    callx r1
    EXPECT_EQ r0, 0x68AC, 0x1607

    lddw r6, helper_callx_target
    mov64 r2, 0x00010000
    mov64 r3, 0x00020000
    callx r6
    EXPECT_EQ r0, 0x00030000, 0x1608
    ; Verify r6 still holds helper_callx_target after callx
    lddw r1, helper_callx_target
    EXPECT_EQ_REG r6, r1, 0x1609

    ; Unaligned CALLX (+4 inside 8-byte instruction slot) truncates (off - text_off)/8 -> rounds down to helper_callx_target!
    lddw r1, helper_callx_target
    add64 r1, 4
    mov64 r2, 0x1111
    mov64 r3, 0x2222
    callx r1
    EXPECT_EQ r0, 0x3333, 0x160B

    ; --- 3. Deep recursion up to exact max valid frame_cnt == 63 ---
    ; helper_recurse(n) makes n nested calls (so depth increases by n),
    ; writing a unique sentinel per frame and returning sum(1..n) = n*(n+1)/2.
    ldxdw r1, [r10+CALL_STK]        ; r1 = max_extra_depth (61 or 62)
    ; Decrement by 1 because calling helper_recurse itself adds 1 frame!
    add64 r1, -1
    mov64 r6, r1                    ; save n0
    call helper_recurse

    ; Compute expected n0*(n0+1)/2 (avoiding mul/div for cross-version cleanliness!)
    ; Use simple loop to compute sum(1..n0)
    mov64 r2, 0
    mov64 r3, r6
sum_expected_loop:
    jeq r3, 0, sum_expected_done
    add64 r2, r3
    add64 r3, -1
    ja sum_expected_loop
sum_expected_done:
    EXPECT_EQ_REG r0, r2, 0x160A

    FRAME_POP 64
    mov64 r0, 0
    exit

; Clobbers all callee-saved registers r6..r9 (VM must restore them on exit!)
; Returns r1 + r2 + r3 + r4 + r5
helper_clobber_and_sum:
    lddw r6, 0xBAD0000000000006
    lddw r7, 0xBAD0000000000007
    lddw r8, 0xBAD0000000000008
    lddw r9, 0xBAD0000000000009
    mov64 r0, r1
    add64 r0, r2
    add64 r0, r3
    add64 r0, r4
    add64 r0, r5
    exit

; Target for CALLX test: returns r2 + r3, clobbers r6
helper_callx_target:
    lddw r6, 0xDEADDEADDEADDEAD
    mov64 r0, r2
    add64 r0, r3
    exit

; Recursive function testing stack-frame isolation up to frame_cnt == 63
; Input: r1 = n (>= 0)
; Returns: sum(1..n), or 0x16FF on frame corruption
helper_recurse:
    jeq r1, 0, rec_base
    FRAME_PUSH 64
.if HAS_MANUAL_STACK
    .equ REC_STK, 0
.else
    .equ REC_STK, -64
.endif
    ; Compute unique frame magic = (n << 32) | (n ^ 0xA5A5A5A5)
    mov64 r2, r1
    lsh64 r2, 32
    mov64 r3, r1
    xor32 r3, 0xA5A5A5A5
    or64 r2, r3
    stxdw [r10+REC_STK], r2         ; store magic in our private stack frame
    stxdw [r10+REC_STK+8], r1       ; store n in our private stack frame
    mov64 r6, r2                    ; also save in callee-saved r6
    mov64 r7, r1                    ; also save in callee-saved r7

    add64 r1, -1
    call helper_recurse

    ; Propagate error if inner call failed
    lddw r3, 0x16FF
    jeq r0, r3, rec_fail

    ; Verify our stack frame was untouched by deeper frames!
    ldxdw r2, [r10+REC_STK]
    jne r2, r6, rec_corrupt
    ldxdw r3, [r10+REC_STK+8]
    jne r3, r7, rec_corrupt

    add64 r0, r7
    FRAME_POP 64
    exit

rec_corrupt:
    lddw r0, 0x16FF
rec_fail:
    FRAME_POP 64
    exit

rec_base:
    mov64 r0, 0
    exit
