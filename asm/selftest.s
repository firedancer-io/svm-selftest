; ============================================================================
; selftest.s — Top-level on-chain sBPF selftest program
;
; Assemble for any sBPF version (v0, v1, v2, v3, v4) using:
;   python3 sbpf_asm.py -v <0|1|2|3> asm/selftest.s -o selftest_v<N>.so
;
; Every sBPF version exposes the exact same command dispatch ABI via
; instr_data[0] (see common.s for full command table).
; ============================================================================

.globl entrypoint
.text
entrypoint:
    ; Save entrypoint ABI registers r2..r5 (instruction_data_offset + SIMD-0683 metadata)
    lddw  r6, MM_HEAP
    stxdw [r6+H_ENTRY_R2], r2
    stxdw [r6+H_ENTRY_R3], r3
    stxdw [r6+H_ENTRY_R4], r4
    stxdw [r6+H_ENTRY_R5], r5

    ; Parse ABI v1 serialized input buffer (r1 = 0x400000000) into heap table
    call parse_input

    ; Read command ID from instr_data[0] (empty instruction data -> CMD_NOOP)
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_DATA_LEN]
    jeq r1, 0, ret_ok
    ldxdw r2, [r6+H_DATA_PTR]
    ldxb r3, [r2+0]                 ; r3 = cmd_id

    ; --- ISA test commands (0x00..0x08) ---
    jeq r3, CMD_NOOP,                   ret_ok
    jeq r3, CMD_ISA_ALU32,              run_alu32
    jeq r3, CMD_ISA_ALU64,              run_alu64
    jeq r3, CMD_ISA_PQR,                run_pqr
    jeq r3, CMD_ISA_ENDIAN,             run_endian
    jeq r3, CMD_ISA_MEM,                run_mem
    jeq r3, CMD_ISA_JMP,                run_jmp
    jeq r3, CMD_ISA_CALL,               run_call
    jeq r3, CMD_ISA_ALL,                run_isa_all

    ; --- Account runtime commands (0x10..0x15) ---
    jeq r3, CMD_ACCT_WRITE,             run_acct_write
    jeq r3, CMD_ACCT_REALLOC,           run_acct_realloc
    jeq r3, CMD_ACCT_CLOSE,             run_acct_close
    jeq r3, CMD_ACCT_TRANSFER,          run_acct_transfer
    jeq r3, CMD_ACCT_UNBALANCED,        run_acct_unbalanced
    jeq r3, CMD_ACCT_REALLOC_GROW_SHRK, run_acct_grow_shrink
    jeq r3, CMD_ACCT_EDGE,              run_acct_edge

    ; --- PDA & CPI commands (0x20..0x28) ---
    jeq r3, CMD_PDA_VERIFY,             run_pda_verify
    jeq r3, CMD_CPI_C_SIGNED,           run_cpi_c_signed
    jeq r3, CMD_CPI_RUST_SIGNED,        run_cpi_rust_signed
    jeq r3, CMD_CPI_CALLEE_CHECK,       run_cpi_callee_check
    jeq r3, CMD_CPI_RECURSE,            run_cpi_recurse
    jeq r3, CMD_RETDATA_EDGE,           run_retdata_edge
    jeq r3, CMD_RETDATA_FAULT,          run_retdata_fault
    jeq r3, CMD_CPI_EDGE,               run_cpi_edge
    jeq r3, CMD_CPI_FAULT,              run_cpi_fault

    ; --- Syscall commands (0x30..0x35) ---
    jeq r3, CMD_SYSCALLS,               run_syscalls
    jeq r3, CMD_SYSCALL_MULTI3,         run_multi3
    jeq r3, CMD_SYSCALL_REALLOC_MEM,    run_syscall_realloc_mem
    jeq r3, CMD_SYSCALL_REALLOC_FAULT,  run_syscall_realloc_fault
    jeq r3, CMD_SYSCALL_CRYPTO_EXT,     run_syscall_crypto_ext
    jeq r3, CMD_SYSCALL_NEG,            run_syscall_neg

    ; --- CU burn & intentional revert/fault commands (0x40, 0x50..0x57) ---
    jeq r3, CMD_CU_BURN,                run_cu_burn
    jeq r3, CMD_REVERT_CUSTOM,          run_revert_custom
    jeq r3, CMD_REVERT_ABORT,           run_revert_abort
    jeq r3, CMD_REVERT_PANIC,           run_revert_panic
    jeq r3, CMD_FAULT_DIV0,             run_fault_div0
    jeq r3, CMD_FAULT_DIV_OVERFLOW,     run_fault_div_overflow
    jeq r3, CMD_FAULT_CALL_DEPTH,       run_fault_call_depth
    jeq r3, CMD_FAULT_ACCESS,           run_fault_access
    jeq r3, CMD_FAULT_CALLX_OOB,        run_fault_callx_oob

    ; Unknown command ID -> custom error 0xDEAD
    lddw r0, 0xDEAD
    exit

ret_ok:
    mov64 r0, 0
    exit

run_alu32:
    call test_isa_alu32
    exit
run_alu64:
    call test_isa_alu64
    exit
run_pqr:
    call test_isa_pqr
    exit
run_endian:
    call test_isa_endian
    exit
run_mem:
    call test_isa_mem
    exit
run_jmp:
    call test_isa_jmp
    exit
run_call:
    mov64 r1, 62                    ; entrypoint(0) -> test_isa_call(1) + 62 -> depth 63!
    call test_isa_call
    exit
run_isa_all:
    call test_isa_all
    exit

run_acct_write:
    call cmd_acct_write
    exit
run_acct_realloc:
    call cmd_acct_realloc
    exit
run_acct_close:
    call cmd_acct_close
    exit
run_acct_transfer:
    call cmd_acct_transfer
    exit
run_acct_unbalanced:
    call cmd_acct_unbalanced
    exit
run_acct_grow_shrink:
    call cmd_acct_realloc_grow_shrink
    exit
run_acct_edge:
    call cmd_acct_edge
    exit

run_pda_verify:
    call cmd_pda_verify
    exit
run_cpi_c_signed:
    call cmd_cpi_c_signed
    exit
run_cpi_rust_signed:
    call cmd_cpi_rust_signed
    exit
run_cpi_callee_check:
    call cmd_cpi_callee_check
    exit
run_cpi_recurse:
    call cmd_cpi_recurse
    exit
run_retdata_edge:
    call cmd_retdata_edge
    exit
run_retdata_fault:
    call cmd_retdata_fault
    exit
run_cpi_edge:
    call cmd_cpi_edge
    exit
run_cpi_fault:
    call cmd_cpi_fault
    exit

run_syscalls:
    call cmd_syscalls
    exit
run_multi3:
    call cmd_syscall_multi3
    exit
run_syscall_realloc_mem:
    call cmd_syscall_realloc_mem
    exit
run_syscall_realloc_fault:
    call cmd_syscall_realloc_fault
    exit
run_syscall_crypto_ext:
    call cmd_syscall_crypto_ext
    exit
run_syscall_neg:
    call cmd_syscall_neg
    exit

run_cu_burn:
    call cmd_cu_burn
    exit
run_revert_custom:
    call cmd_revert_custom
    exit
run_revert_abort:
    call cmd_revert_abort
    exit
run_revert_panic:
    call cmd_revert_panic
    exit
run_fault_div0:
    call cmd_fault_div0
    exit
run_fault_div_overflow:
    call cmd_fault_div_overflow
    exit
run_fault_call_depth:
    call cmd_fault_call_depth
    exit
run_fault_access:
    call cmd_fault_access
    exit
run_fault_callx_oob:
    call cmd_fault_callx_oob
    exit

; ----------------------------------------------------------------------------
; test_isa_all — Runs every ISA suite in sequence; stops on first failure
; ----------------------------------------------------------------------------
test_isa_all:
    call test_isa_alu32
    jne r0, 0, isa_all_fail
    call test_isa_alu64
    jne r0, 0, isa_all_fail
    call test_isa_pqr
    jne r0, 0, isa_all_fail
    call test_isa_endian
    jne r0, 0, isa_all_fail
    call test_isa_mem
    jne r0, 0, isa_all_fail
    call test_isa_jmp
    jne r0, 0, isa_all_fail
    mov64 r1, 61                    ; entrypoint(0) -> test_isa_all(1) -> test_isa_call(2) + 61 -> depth 63!
    call test_isa_call
isa_all_fail:
    exit

; ----------------------------------------------------------------------------
; Include all modular test suites
; ----------------------------------------------------------------------------
.include "common.s"
.include "isa_alu32.s"
.include "isa_alu64.s"
.include "isa_pqr.s"
.include "isa_endian.s"
.include "isa_mem.s"
.include "isa_jmp.s"
.include "isa_call.s"
.include "runtime_acct.s"
.include "runtime_pda_cpi.s"
.include "runtime_cpi_edge.s"
.include "runtime_syscalls.s"
.include "runtime_mem_edge.s"
.include "runtime_cu_faults.s"
