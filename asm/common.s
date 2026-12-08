; ============================================================================
; common.s — Shared constants, macros, and ABI v1 input parser
; Compatible with sBPF v0, v1, v2, v3 (and v4)
; ============================================================================

; Fixed VM memory map addresses
.equ MM_RODATA_V3,     0x000000000
.equ MM_PROG,          0x100000000
.equ MM_STACK,         0x200000000
.equ MM_HEAP,          0x300000000
.equ MM_INPUT,         0x400000000
.equ MM_UNMAPPED,      0x500000000

; Heap layout (rooted at MM_HEAP = 0x300000000)
.equ H_ACCT_CNT,       0x0000     ; u64
.equ H_DATA_PTR,       0x0008     ; u64 (vaddr of instr_data[0])
.equ H_DATA_LEN,       0x0010     ; u64
.equ H_PROG_ID,        0x0018     ; u64 (vaddr of 32-byte current program_id)
.equ H_ACCT_PTRS,      0x0020     ; u64[32] (0x0020..0x0120)
.equ H_RENT_PTRS,      0x0120     ; u64[32] (0x0120..0x0220)
.equ H_ACCT_DUP,       0x0220     ; u8[32]  (0x0220..0x0240)
.equ H_ENTRY_R2,       0x0240     ; u64 (entrypoint r2: instruction_data_offset)
.equ H_ENTRY_R3,       0x0248     ; u64 (entrypoint r3: instruction_data_len)
.equ H_ENTRY_R4,       0x0250     ; u64 (entrypoint r4: account_pointers_offset)
.equ H_ENTRY_R5,       0x0258     ; u64 (entrypoint r5: acct_cnt)
.equ H_SCRATCH,        0x1000     ; general scratch area (0x1000..0x3FFF)
.equ H_HEAP_HIGH,      0x5000     ; > 16KB to exercise lazy heap growth

; Account header field offsets (ABI v1)
.equ ACC_DUP,          0
.equ ACC_IS_SIGNER,    1
.equ ACC_IS_WRITABLE,  2
.equ ACC_EXECUTABLE,   3
.equ ACC_PUBKEY,       8
.equ ACC_OWNER,        40
.equ ACC_LAMPORTS,     72
.equ ACC_DATA_LEN,     80
.equ ACC_DATA,         88

; Command IDs (instr_data[0])
.equ CMD_NOOP,                   0x00
.equ CMD_ISA_ALU32,              0x01
.equ CMD_ISA_ALU64,              0x02
.equ CMD_ISA_PQR,                0x03
.equ CMD_ISA_ENDIAN,             0x04
.equ CMD_ISA_MEM,                0x05
.equ CMD_ISA_JMP,                0x06
.equ CMD_ISA_CALL,               0x07
.equ CMD_ISA_ALL,                0x08

.equ CMD_ACCT_WRITE,             0x10
.equ CMD_ACCT_REALLOC,           0x11
.equ CMD_ACCT_CLOSE,             0x12
.equ CMD_ACCT_TRANSFER,          0x13
.equ CMD_ACCT_UNBALANCED,        0x14
.equ CMD_ACCT_REALLOC_GROW_SHRK, 0x15
.equ CMD_ACCT_EDGE,              0x16

.equ CMD_PDA_VERIFY,             0x20
.equ CMD_CPI_C_SIGNED,           0x21
.equ CMD_CPI_RUST_SIGNED,        0x22
.equ CMD_CPI_CALLEE_CHECK,       0x23
.equ CMD_CPI_RECURSE,            0x24
.equ CMD_RETDATA_EDGE,           0x25
.equ CMD_RETDATA_FAULT,          0x26
.equ CMD_CPI_EDGE,               0x27
.equ CMD_CPI_FAULT,              0x28

.equ CMD_SYSCALLS,               0x30
.equ CMD_SYSCALL_MULTI3,         0x31
.equ CMD_SYSCALL_REALLOC_MEM,    0x32
.equ CMD_SYSCALL_REALLOC_FAULT,  0x33
.equ CMD_SYSCALL_CRYPTO_EXT,     0x34
.equ CMD_SYSCALL_NEG,            0x35

.equ CMD_CU_BURN,                0x40

.equ CMD_REVERT_CUSTOM,          0x50
.equ CMD_REVERT_ABORT,           0x51
.equ CMD_REVERT_PANIC,           0x52
.equ CMD_FAULT_DIV0,             0x53
.equ CMD_FAULT_DIV_OVERFLOW,     0x54
.equ CMD_FAULT_CALL_DEPTH,       0x55
.equ CMD_FAULT_ACCESS,           0x56
.equ CMD_FAULT_CALLX_OOB,        0x57

; ----------------------------------------------------------------------------
; Macros
; ----------------------------------------------------------------------------

; Assert register equals 64-bit immediate; clobbers r9. On mismatch returns err.
.macro EXPECT_EQ reg, expected, err
    lddw r9, \expected
    jeq \reg, r9, expect_ok_\@
    lddw r0, \err
    exit
expect_ok_\@:
.endm

; Assert two registers are equal. On mismatch returns err.
.macro EXPECT_EQ_REG reg_a, reg_b, err
    jeq \reg_a, \reg_b, expect_r_ok_\@
    lddw r0, \err
    exit
expect_r_ok_\@:
.endm

; Return a failure error code from current function
.macro RET_ERR err
    lddw r0, \err
    exit
.endm

; Manual stack frame bump for v1/v2 (no-op on v0/v3 where VM bumps r10 by 4KB)
.macro FRAME_PUSH sz
.if HAS_MANUAL_STACK
    add64 r10, -\sz
.endif
.endm

.macro FRAME_POP sz
.if HAS_MANUAL_STACK
    add64 r10, \sz
.endif
.endm

; Load account[idx] base pointer into dst (uses dst as scratch; idx is imm 0..31)
.macro LOAD_ACCT_PTR dst, idx
    lddw \dst, MM_HEAP + H_ACCT_PTRS + (\idx) * 8
    ldxdw \dst, [\dst+0]
.endm

; ----------------------------------------------------------------------------
; parse_input(r1 = input_start) -> populates heap metadata table at MM_HEAP
; Preserves callee-saved r6..r9 via stack-free register usage (only r1..r5 + r6)
; ----------------------------------------------------------------------------
.text
parse_input:
    lddw r6, MM_HEAP
    ldxdw r2, [r1+0]                ; r2 = acct_cnt
    stxdw [r6+H_ACCT_CNT], r2
    add64 r1, 8                     ; p += 8
    mov64 r3, 0                     ; i = 0

parse_acct_loop:
    jge r3, r2, parse_acct_done
    ldxb r4, [r1+0]                 ; r4 = dup_marker

    ; Record dup marker if i < 32
    jge r3, 32, parse_skip_dup_rec
    mov64 r5, r6
    add64 r5, H_ACCT_DUP
    add64 r5, r3
    stxb [r5+0], r4
parse_skip_dup_rec:

    jne r4, 0xFF, parse_acct_is_dup

    ; Non-duplicate account at r1
    jge r3, 32, parse_skip_ptr_rec
    mov64 r5, r3
    lsh64 r5, 3
    add64 r5, r6
    stxdw [r5+H_ACCT_PTRS], r1
parse_skip_ptr_rec:

    ldxdw r5, [r1+ACC_DATA_LEN]     ; data_len
    add64 r5, 7
    and64 r5, -8                    ; align_up(data_len, 8)
    add64 r1, ACC_DATA
    add64 r1, r5
    add64 r1, 10240                 ; r1 now points to rent_epoch

    jge r3, 32, parse_skip_rent_rec
    mov64 r5, r3
    lsh64 r5, 3
    add64 r5, r6
    stxdw [r5+H_RENT_PTRS], r1
parse_skip_rent_rec:

    add64 r1, 8                     ; skip rent_epoch -> next account
    ja parse_acct_next

parse_acct_is_dup:
    ; Duplicate account: mirror original acct_ptr and rent_ptr if both < 32
    jge r3, 32, parse_dup_advance
    jge r4, 32, parse_dup_advance
    mov64 r5, r4
    lsh64 r5, 3
    add64 r5, r6
    ldxdw r7, [r5+H_ACCT_PTRS]
    ldxdw r8, [r5+H_RENT_PTRS]
    mov64 r5, r3
    lsh64 r5, 3
    add64 r5, r6
    stxdw [r5+H_ACCT_PTRS], r7
    stxdw [r5+H_RENT_PTRS], r8
parse_dup_advance:
    add64 r1, 8

parse_acct_next:
    add64 r3, 1
    ja parse_acct_loop

parse_acct_done:
    ldxdw r2, [r1+0]                ; instr_data_len
    stxdw [r6+H_DATA_LEN], r2
    add64 r1, 8                     ; instr_data_ptr
    stxdw [r6+H_DATA_PTR], r1
    add64 r1, r2                    ; program_id_ptr
    stxdw [r6+H_PROG_ID], r1
    mov64 r0, 0
    exit
