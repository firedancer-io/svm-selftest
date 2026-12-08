; ============================================================================
; runtime_cu_faults.s — CU burn + every intentional revert & VM fault mode
; Error codes: 0x2301..0x23FF
;
; Covers:
;   - CMD_CU_BURN (0x40): parameterized CU burn loop (succeed or exhaust CUs!)
;   - CMD_REVERT_CUSTOM (0x50): custom program error code (+ optional pre-mutation)
;   - CMD_REVERT_ABORT  (0x51): abort syscall (+ optional pre-mutation)
;   - CMD_REVERT_PANIC  (0x52): sol_panic_ syscall with .rodata filename/line/col
;   - CMD_FAULT_DIV0    (0x53): runtime divide/mod by 0 (incl. 32-bit 0x1_0000_0000!)
;   - CMD_FAULT_DIV_OVERFLOW (0x54): V2 signed div/rem INT_MIN / -1 overflow!
;   - CMD_FAULT_CALL_DEPTH   (0x55): depth 64 call stack overflow
;   - CMD_FAULT_ACCESS       (0x56): unmapped, rodata write, heap OOB, stack OOB,
;                                    region-0/1 split check (V0-2 vs V3!)
;   - CMD_FAULT_CALLX_OOB    (0x57): callx outside text segment
; ============================================================================

.rodata
.align 8
ro_panic_file:
    .ascii "selftest.s"
.equ RO_PANIC_FILE_LEN, 10

.text

; ----------------------------------------------------------------------------
; CMD_CU_BURN (0x40)
;   data: [0x40, iters:u64_le, optional log_cu:u8]
;   Tight 2-insn-per-iter countdown loop (~2 CUs/iter).
; ----------------------------------------------------------------------------
cmd_cu_burn:
    lddw r6, MM_HEAP
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 9, cu_err_data
    ldxdw r7, [r6+H_DATA_PTR]
    ldxdw r1, [r7+1]                ; iters

cu_burn_loop:
    jeq r1, 0, cu_burn_done
    add64 r1, -1
    ja cu_burn_loop

cu_burn_done:
    jlt r2, 10, cu_burn_exit
    ldxb r3, [r7+9]
    jeq r3, 0, cu_burn_exit
    syscall sol_log_compute_units_
cu_burn_exit:
    mov64 r0, 0
    exit

cu_err_data:
    RET_ERR 0x23F1

; ----------------------------------------------------------------------------
; CMD_REVERT_CUSTOM (0x50)
;   data: [0x50, err_code:u64_le, optional mutate_acct0:u8]
;   Optionally mutates acct[0].data[0] ^= 0xFF before returning non-zero r0,
;   allowing caller to verify full state rollback on error.
; ----------------------------------------------------------------------------
cmd_revert_custom:
    lddw r6, MM_HEAP
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 9, cu_err_data
    ldxdw r7, [r6+H_DATA_PTR]

    jlt r2, 10, rev_custom_ret
    ldxb r3, [r7+9]
    jeq r3, 0, rev_custom_ret
    ldxdw r4, [r6+H_ACCT_CNT]
    jeq r4, 0, rev_custom_ret
    LOAD_ACCT_PTR r5, 0
    ldxb r1, [r5+ACC_DATA]
    xor64 r1, 0xFF
    stxb [r5+ACC_DATA], r1

rev_custom_ret:
    ldxdw r0, [r7+1]                ; return requested non-zero program error!
    exit

; ----------------------------------------------------------------------------
; CMD_REVERT_ABORT (0x51)
;   data: [0x51, optional mutate_acct0:u8]
; ----------------------------------------------------------------------------
cmd_revert_abort:
    lddw r6, MM_HEAP
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 2, rev_do_abort
    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r3, [r7+1]
    jeq r3, 0, rev_do_abort
    ldxdw r4, [r6+H_ACCT_CNT]
    jeq r4, 0, rev_do_abort
    LOAD_ACCT_PTR r5, 0
    ldxb r1, [r5+ACC_DATA]
    xor64 r1, 0xFF
    stxb [r5+ACC_DATA], r1
rev_do_abort:
    syscall abort
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_REVERT_PANIC (0x52)
;   Calls sol_panic_("selftest.s", 10, line=42, col=7)
; ----------------------------------------------------------------------------
cmd_revert_panic:
    lddw r1, ro_panic_file
    mov64 r2, RO_PANIC_FILE_LEN
    mov64 r3, 42
    mov64 r4, 7
    syscall sol_panic_
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_FAULT_DIV0 (0x53)
;   data: [0x53, sub:u8]
;     0: 64-bit div by 0
;     1: 32-bit div by 0x1_0000_0000 (non-zero u64, zero low 32 bits!)
;     2: 64-bit mod/rem by 0
;     3: 32-bit mod/rem by 0x1_0000_0000
;     4: V2 sdiv32 by 0x1_0000_0000 (V0/1/3 -> sub 1)
;     5: V2 sdiv64 by 0             (V0/1/3 -> sub 0)
;     6: V2 srem32 by 0x1_0000_0000 (V0/1/3 -> sub 3)
;     7: V2 srem64 by 0             (V0/1/3 -> sub 2)
; ----------------------------------------------------------------------------
cmd_fault_div0:
    lddw r6, MM_HEAP
    ldxdw r2, [r6+H_DATA_LEN]
    mov64 r3, 0
    jlt r2, 2, div0_dispatch
    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r3, [r7+1]

div0_dispatch:
    mov64 r1, 12345
    mov64 r2, 0
    lddw r4, 0x0000000100000000     ; non-zero 64-bit, ZERO low 32 bits!

    jeq r3, 0, div0_sub0
    jeq r3, 1, div0_sub1
    jeq r3, 2, div0_sub2
    jeq r3, 3, div0_sub3
    jeq r3, 4, div0_sub4
    jeq r3, 5, div0_sub5
    jeq r3, 6, div0_sub6
    jeq r3, 7, div0_sub7
    RET_ERR 0x23F2

div0_sub0:
.if HAS_PQR
    udiv64 r1, r2
.else
    div64 r1, r2
.endif
    exit

div0_sub1:
.if HAS_PQR
    udiv32 r1, r4
.else
    div32 r1, r4
.endif
    exit

div0_sub2:
.if HAS_PQR
    urem64 r1, r2
.else
    mod64 r1, r2
.endif
    exit

div0_sub3:
.if HAS_PQR
    urem32 r1, r4
.else
    mod32 r1, r4
.endif
    exit

div0_sub4:
.if HAS_PQR
    sdiv32 r1, r4
.else
    div32 r1, r4
.endif
    exit

div0_sub5:
.if HAS_PQR
    sdiv64 r1, r2
.else
    div64 r1, r2
.endif
    exit

div0_sub6:
.if HAS_PQR
    srem32 r1, r4
.else
    mod32 r1, r4
.endif
    exit

div0_sub7:
.if HAS_PQR
    srem64 r1, r2
.else
    mod64 r1, r2
.endif
    exit

; ----------------------------------------------------------------------------
; CMD_FAULT_DIV_OVERFLOW (0x54) — V2 ONLY (signed INT_MIN / -1 overflow!)
;   data: [0x54, sub:u8]
;     0: sdiv32_imm(INT32_MIN, -1)   4: srem32_imm(INT32_MIN, -1)
;     1: sdiv32_reg(INT32_MIN, -1)   5: srem32_reg(INT32_MIN, -1)
;     2: sdiv64_imm(INT64_MIN, -1)   6: srem64_imm(INT64_MIN, -1)
;     3: sdiv64_reg(INT64_MIN, -1)   7: srem64_reg(INT64_MIN, -1)
; ----------------------------------------------------------------------------
cmd_fault_div_overflow:
.if HAS_PQR
    lddw r6, MM_HEAP
    ldxdw r2, [r6+H_DATA_LEN]
    mov64 r3, 0
    jlt r2, 2, divof_dispatch
    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r3, [r7+1]

divof_dispatch:
    lddw r1, 0x0000000080000000     ; INT32_MIN
    lddw r4, 0x8000000000000000     ; INT64_MIN
    mov64 r2, -1

    jeq r3, 0, divof_0
    jeq r3, 1, divof_1
    jeq r3, 2, divof_2
    jeq r3, 3, divof_3
    jeq r3, 4, divof_4
    jeq r3, 5, divof_5
    jeq r3, 6, divof_6
    jeq r3, 7, divof_7
    RET_ERR 0x23F3

divof_0:
    sdiv32 r1, -1
    exit
divof_1:
    sdiv32 r1, r2
    exit
divof_2:
    sdiv64 r4, -1
    exit
divof_3:
    sdiv64 r4, r2
    exit
divof_4:
    srem32 r1, -1
    exit
divof_5:
    srem32 r1, r2
    exit
divof_6:
    srem64 r4, -1
    exit
divof_7:
    srem64 r4, r2
    exit
.else
    ; V0/V1/V3 have no signed division instructions
    RET_ERR 0xEE00
.endif

; ----------------------------------------------------------------------------
; CMD_FAULT_CALL_DEPTH (0x55) — Infinite recursion triggers frame_cnt == 64 fault
; ----------------------------------------------------------------------------
cmd_fault_call_depth:
    call fault_infinite_recurse
    mov64 r0, 0
    exit

fault_infinite_recurse:
    add64 r1, 1                     ; ensure relative call offset is -2 (never -1 V0-V2 reloc sentinel!)
    call fault_infinite_recurse
    exit

; ----------------------------------------------------------------------------
; CMD_FAULT_ACCESS (0x56)
;   data: [0x56, sub:u8]
;     0: Load from unmapped region 5 (0x500000000) -> AccessViolation
;     1: Store to .rodata                          -> AccessViolation
;     2: Store past heap max (0x300040000 = 256KB) -> AccessViolation
;     3: Access past stack top                     -> StackAccessViolation / AccessViolation
;     4: Region 0/1 split check:
;          V0-V2: load from 0x0 (unmapped)
;          V3+:   load from 0x100000000 (execute-only bytecode region!)
; ----------------------------------------------------------------------------
cmd_fault_access:
    lddw r6, MM_HEAP
    ldxdw r2, [r6+H_DATA_LEN]
    mov64 r3, 0
    jlt r2, 2, acc_fault_dispatch
    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r3, [r7+1]

acc_fault_dispatch:
    jeq r3, 0, acc_fault_unmapped
    jeq r3, 1, acc_fault_rodata_st
    jeq r3, 2, acc_fault_heap_oob
    jeq r3, 3, acc_fault_stack_oob
    jeq r3, 4, acc_fault_region_split
    RET_ERR 0x23F4

acc_fault_unmapped:
    lddw r1, MM_UNMAPPED
    ldxdw r0, [r1+0]
    exit

acc_fault_rodata_st:
    lddw r1, ro_magic_qword
    stdw [r1+0], 0x42
    exit

acc_fault_heap_oob:
    lddw r1, MM_HEAP + 0x40000      ; 256KB = FD_VM_HEAP_MAX (out of bounds!)
    stb [r1+0], 0x42
    exit

acc_fault_stack_oob:
.if HAS_MANUAL_STACK
    ; V1/V2: r10 starts at 0x200040000 (top of 256KB stack); [r10+0] is OOB!
    lddw r1, MM_STACK + 0x40000
    stb [r1+0], 0x42
.else
    ; V0/V3: frame 0 ends at 0x200001000; r10+8 is outside frame (StackAccessViolation)
    ; Note: using 0x200040000+8 guarantees OOB regardless of current frame_cnt!
    lddw r1, MM_STACK + 0x40000
    stb [r1+0], 0x42
.endif
    exit

acc_fault_region_split:
.if HAS_LOWER_RODATA
    ; V3+: region 1 (0x100000000) is execute-only bytecode -> data load MUST fault!
    lddw r1, MM_PROG
    ldxdw r0, [r1+0]
.else
    ; V0-V2: region 0 (0x0) is unmapped -> data load MUST fault!
    mov64 r1, 0
    ldxdw r0, [r1+0]
.endif
    exit

; ----------------------------------------------------------------------------
; CMD_FAULT_CALLX_OOB (0x57)
;   data: [0x57, opt sub:u8]
;     0 (default): CALLX to non-text address -> CallOutsideTextSegment
;     1 (V0/V1/V3): CALLX into 2nd 8-byte slot of LDDW -> UnsupportedInstruction
; ----------------------------------------------------------------------------
cmd_fault_callx_oob:
    lddw  r6, MM_HEAP
    ldxdw r2, [r6+H_DATA_LEN]
    jlt   r2, 2, callx_s0_oob
    ldxdw r7, [r6+H_DATA_PTR]
    ldxb  r3, [r7+1]
    jeq   r3, 1, callx_s1_mid_lddw
callx_s0_oob:
    lddw r1, MM_STACK               ; region 2 != region 1 -> CallOutsideTextSegment!
    callx r1
    mov64 r0, 0
    exit
callx_s1_mid_lddw:
.if HAS_LDDW
    lddw r1, callx_lddw_target
    add64 r1, 8                     ; 2nd slot of LDDW (opcode 0x00) -> UnsupportedInstruction!
    callx r1
    mov64 r0, 0
    exit
callx_lddw_target:
    lddw r0, 0x1122334455667788
    exit
.else
    ; V2 has no LDDW; fall back to OOB callx
    lddw r1, MM_STACK
    callx r1
    mov64 r0, 0
    exit
.endif
