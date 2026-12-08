; ============================================================================
; runtime_acct.s — On-chain account operations: write, duplicate visibility,
;                  realloc (grow/shrink/zero-init/max-increase), close,
;                  lamport transfer, unbalanced lamports error
; Error codes: 0x2001..0x20FF
; ============================================================================

.text

; ----------------------------------------------------------------------------
; CMD_ACCT_WRITE (0x10)
;   acct[0]: writable data account
;   acct[1]: optional duplicate of acct[0] (verified if H_ACCT_DUP[1] == 0)
;   data:    [0x10, offset:u64_le, payload...]
; ----------------------------------------------------------------------------
cmd_acct_write:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 1, acct_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 9, acct_err_data

    ldxdw r7, [r6+H_DATA_PTR]
    ldxdw r8, [r7+1]                ; offset (unaligned u64 load!)
    add64 r2, -9                    ; payload_len = data_len - 9
    add64 r7, 9                     ; payload_ptr

    LOAD_ACCT_PTR r1, 0
    add64 r1, ACC_DATA
    add64 r1, r8                    ; dst = acct0.data + offset
    mov64 r9, r1                    ; save dst for duplicate check
    mov64 r3, r2                    ; len = payload_len
    mov64 r2, r7                    ; src = payload_ptr
    jeq r3, 0, acct_write_done
    ; Save payload_ptr[0] in r6 before syscall (r6..r9 are preserved across syscalls!)
    ldxb r6, [r7+0]
    syscall sol_memcpy_
    EXPECT_EQ r0, 0, 0x2001

    ; If acct_cnt >= 2 and acct[1] is a duplicate of acct[0], verify visibility
    lddw r1, MM_HEAP
    ldxdw r2, [r1+H_ACCT_CNT]
    jlt r2, 2, acct_write_done
    ldxb r3, [r1+H_ACCT_DUP+1]
    jne r3, 0, acct_write_done
    ; Read back through acct_ptrs[1] + ACC_DATA + offset
    LOAD_ACCT_PTR r4, 1
    add64 r4, ACC_DATA
    add64 r4, r8
    ldxb r5, [r4+0]
    EXPECT_EQ_REG r5, r6, 0x2002

acct_write_done:
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_ACCT_REALLOC (0x11)
;   acct[0]: writable program-owned account
;   data:    [0x11, new_len:u64_le, optional fill_byte:u8]
;   Grows or shrinks data_len. If growing and fill_byte provided:
;     - writes fill_byte at data[new_len - 1] (exercises lazy OOB growth!)
;     - if new_len > old_len + 1, asserts data[old_len] == 0 (zero-init!)
; ----------------------------------------------------------------------------
cmd_acct_realloc:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 1, acct_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 9, acct_err_data

    ldxdw r7, [r6+H_DATA_PTR]
    ldxdw r3, [r7+1]                ; r3 = new_len
    LOAD_ACCT_PTR r4, 0
    ldxdw r5, [r4+ACC_DATA_LEN]     ; r5 = old_len
    stxdw [r4+ACC_DATA_LEN], r3     ; update data_len in input header

    ; If data_len < 10 or new_len <= old_len, done
    jlt r2, 10, acct_realloc_done
    jle r3, r5, acct_realloc_done

    ; Write fill_byte at acct0.data + new_len - 1
    ldxb r8, [r7+9]                 ; fill_byte
    mov64 r1, r4
    add64 r1, ACC_DATA
    add64 r1, r3
    add64 r1, -1
    stxb [r1+0], r8

    ; Verify readback of written tail byte
    ldxb r1, [r1+0]
    EXPECT_EQ_REG r1, r8, 0x2003

    ; Verify zero-init of first newly grown byte if new_len > old_len + 1
    mov64 r1, r5
    add64 r1, 1
    jle r3, r1, acct_realloc_done
    mov64 r2, r4
    add64 r2, ACC_DATA
    add64 r2, r5
    ldxb r2, [r2+0]
    EXPECT_EQ r2, 0, 0x2004

acct_realloc_done:
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_ACCT_REALLOC_GROW_SHRK (0x15)
;   acct[0]: writable program-owned account
;   data:    [0x15, delta:u64_le, final_len:u64_le]
;   Grows by delta, writes 0x5A at tail & verifies, then shrinks to final_len.
; ----------------------------------------------------------------------------
cmd_acct_realloc_grow_shrink:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 1, acct_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 17, acct_err_data

    ldxdw r7, [r6+H_DATA_PTR]
    ldxdw r3, [r7+1]                ; delta
    ldxdw r8, [r7+9]                ; final_len
    LOAD_ACCT_PTR r4, 0
    ldxdw r5, [r4+ACC_DATA_LEN]     ; old_len

    jeq r3, 0, acct_gs_shrink
    mov64 r1, r5
    add64 r1, r3                    ; grown_len = old_len + delta
    stxdw [r4+ACC_DATA_LEN], r1
    mov64 r2, r4
    add64 r2, ACC_DATA
    add64 r2, r1
    add64 r2, -1
    stb [r2+0], 0x5A
    ldxb r2, [r2+0]
    EXPECT_EQ r2, 0x5A, 0x2005

acct_gs_shrink:
    stxdw [r4+ACC_DATA_LEN], r8
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_ACCT_CLOSE (0x12)
;   acct[0]: writable program-owned account to close
;   acct[1]: writable recipient account for drained lamports
;   Transfers all lamports, zeroes data, sets data_len=0, sets owner=System(0).
; ----------------------------------------------------------------------------
cmd_acct_close:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 2, acct_err_accts

    LOAD_ACCT_PTR r6, 0             ; r6 = acct0
    LOAD_ACCT_PTR r7, 1             ; r7 = acct1

    ; Drain lamports from acct0 to acct1
    ldxdw r1, [r6+ACC_LAMPORTS]
    ldxdw r2, [r7+ACC_LAMPORTS]
    add64 r2, r1
    stxdw [r7+ACC_LAMPORTS], r2
    stdw [r6+ACC_LAMPORTS], 0

    ; Zero acct0 data if data_len > 0
    ldxdw r3, [r6+ACC_DATA_LEN]
    jeq r3, 0, acct_close_zero_owner
    mov64 r1, r6
    add64 r1, ACC_DATA
    mov64 r2, 0
    syscall sol_memset_
    EXPECT_EQ r0, 0, 0x2006
    stdw [r6+ACC_DATA_LEN], 0

acct_close_zero_owner:
    ; Set owner to System Program (32 zero bytes)
    mov64 r1, r6
    add64 r1, ACC_OWNER
    mov64 r2, 0
    mov64 r3, 32
    syscall sol_memset_
    EXPECT_EQ r0, 0, 0x2007

    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_ACCT_TRANSFER (0x13)
;   acct[0]: writable program-owned source account
;   acct[1]: writable destination account
;   data:    [0x13, amount:u64_le]
; ----------------------------------------------------------------------------
cmd_acct_transfer:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 2, acct_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 9, acct_err_data

    ldxdw r7, [r6+H_DATA_PTR]
    ldxdw r3, [r7+1]                ; amount
    LOAD_ACCT_PTR r4, 0
    LOAD_ACCT_PTR r5, 1

    ldxdw r1, [r4+ACC_LAMPORTS]
    jlt r1, r3, acct_err_funds
    sub64 r1, r3
    stxdw [r4+ACC_LAMPORTS], r1

    ldxdw r2, [r5+ACC_LAMPORTS]
    add64 r2, r3
    stxdw [r5+ACC_LAMPORTS], r2
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_ACCT_UNBALANCED (0x14)
;   acct[0]: writable account — adds 1 lamport out of thin air -> runtime error
; ----------------------------------------------------------------------------
cmd_acct_unbalanced:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 1, acct_err_accts
    LOAD_ACCT_PTR r4, 0
    ldxdw r1, [r4+ACC_LAMPORTS]
    add64 r1, 1
    stxdw [r4+ACC_LAMPORTS], r1
    mov64 r0, 0
    exit

acct_err_accts:
    RET_ERR 0x20F1
acct_err_data:
    RET_ERR 0x20F2
acct_err_funds:
    RET_ERR 0x20F3

; ----------------------------------------------------------------------------
; CMD_ACCT_EDGE (0x16)
;   [0x16, sub:u8]
;   Direct-mapping & account state edge cases:
;     sub 0: Zero-length account (orig_dlen==0) realloc padding expansion via
;            sol_memset_ + direct VM store, verify full 10 KiB pad, bump len->32
;     sub 1: Direct VM load from unexpanded 0-byte account -> InvalidRealloc
;            (writable) or AccountDataTooSmall (read-only)
;     sub 2: Direct VM store (stb) to acct[0].data[0] -> ReadonlyDataModified
;            (read-only) or ExternalAccountDataModified (external owner)
;     sub 3: Owner reassignment (zero data, set acct[0].owner = acct[1].pubkey)
;     sub 4: Modifying acct[0].owner when NOT owned by self -> ModifiedProgramId
;     sub 5: 10 MiB max account size clamp (orig_dlen = 10485760 - 64):
;            sol_memset_ at data+orig_dlen len=64 succeeds & bumps len->10485760
;     sub 6: 1 byte PAST 10 MiB cap inside 10 KiB reserved space -> InvalidRealloc
; ----------------------------------------------------------------------------
cmd_acct_edge:
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jlt   r2, 2, acct_err_data

    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r3, [r1+1]
    jeq   r3, 7, ae_s7_heap_offset
    jeq   r3, 10, ae_s10_entry_abi

    lddw  r1, MM_HEAP + H_ACCT_CNT
    ldxdw r1, [r1+0]
    jlt   r1, 1, acct_err_accts

    LOAD_ACCT_PTR r6, 0             ; r6 = acct[0] header
    mov64 r7, r6
    add64 r7, ACC_DATA              ; r7 = acct[0].data
    ldxdw r8, [r6+ACC_DATA_LEN]     ; r8 = orig_dlen

    jeq r3, 0, ae_s0_zero_len_expand
    jeq r3, 1, ae_s1_zero_len_load
    jeq r3, 2, ae_s2_vm_store
    jeq r3, 3, ae_s3_owner_assign
    jeq r3, 4, ae_s4_owner_modify_ext
    jeq r3, 5, ae_s5_10m_exact
    jeq r3, 6, ae_s6_10m_over1
    jeq r3, 8, ae_s8_rent_drain
    jeq r3, 9, ae_s9_1b_realloc
    RET_ERR 0x20EE

; sub 0: Zero-length account (orig_dlen==0) lazy realloc expansion via syscall + VM store
ae_s0_zero_len_expand:
    EXPECT_EQ r8, 0, 0x2080
    mov64 r1, r7                    ; data + 0 (unexpanded 10 KiB realloc region!)
    mov64 r2, 0xCC
    mov64 r3, 16
    syscall sol_memset_
    stb   [r7+16], 0xDD
    ; Verify written bytes + far end of 10 KiB padding readable & zeroed
    ldxb  r1, [r7+0]
    EXPECT_EQ r1, 0xCC, 0x2081
    ldxb  r1, [r7+16]
    EXPECT_EQ r1, 0xDD, 0x2082
    ldxb  r1, [r7+4096]
    EXPECT_EQ r1, 0, 0x2083
    ldxb  r1, [r7+10239]
    EXPECT_EQ r1, 0, 0x2084
    stdw  [r6+ACC_DATA_LEN], 32
    mov64 r0, 0
    exit

; sub 1: Direct VM load from unexpanded 0-byte account
ae_s1_zero_len_load:
    EXPECT_EQ r8, 0, 0x2085
    ldxb  r0, [r7+0]
    RET_ERR 0x2086

; sub 2: Direct VM store to acct[0].data[0]
ae_s2_vm_store:
    stb   [r7+0], 0x99
    RET_ERR 0x2087

; sub 3: Reassign acct[0].owner = acct[1].pubkey (with zeroed data)
ae_s3_owner_assign:
    mov64 r1, r7
    mov64 r2, 0
    mov64 r3, r8
    syscall sol_memset_
    LOAD_ACCT_PTR r2, 1
    add64 r2, ACC_PUBKEY
    mov64 r1, r6
    add64 r1, ACC_OWNER
    mov64 r3, 32
    syscall sol_memcpy_
    mov64 r0, 0
    exit

; sub 4: Attempt to hijack acct[0].owner to self_prog_id when NOT owned by self -> ModifiedProgramId
ae_s4_owner_modify_ext:
    lddw  r2, MM_HEAP + H_PROG_ID
    ldxdw r2, [r2+0]
    mov64 r1, r6
    add64 r1, ACC_OWNER
    mov64 r3, 32
    syscall sol_memcpy_
    mov64 r0, 0
    exit

; sub 5: 10 MiB exact max account size clamp (orig_dlen = 10485760 - 64)
ae_s5_10m_exact:
    EXPECT_EQ r8, 10485696, 0x2088
    mov64 r1, r7
    add64 r1, r8                    ; data + 10485696
    mov64 r2, 0xEE
    mov64 r3, 64                    ; fills up to exact 10485760 (10 MiB)
    syscall sol_memset_
    mov64 r1, r7
    add64 r1, r8
    ldxb  r2, [r1+0]
    EXPECT_EQ r2, 0xEE, 0x2089
    ldxb  r2, [r1+63]
    EXPECT_EQ r2, 0xEE, 0x208A
    lddw  r2, 10485760
    stxdw [r6+ACC_DATA_LEN], r2
    mov64 r0, 0
    exit

; sub 6: 1 byte PAST 10 MiB cap inside 10 KiB reserved address space -> InvalidRealloc
ae_s6_10m_over1:
    EXPECT_EQ r8, 10485696, 0x208B
    mov64 r1, r7
    add64 r1, r8
    add64 r1, 64                    ; offset 10485760 = 1B past FD_RUNTIME_ACC_SZ_MAX!
    mov64 r2, 0xEE
    mov64 r3, 1
    syscall sol_memset_
    RET_ERR 0x208C

; sub 7: [0x16, 7, offset:u32_le] — write & read 1 byte at MM_HEAP + offset (tests 32KiB & 256KiB heap limits!)
ae_s7_heap_offset:
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxw  r2, [r1+2]                ; u32 offset (zero-extended)
    lddw  r3, MM_HEAP
    add64 r3, r2
    stb   [r3+0], 0x5E
    ldxb  r4, [r3+0]
    EXPECT_EQ r4, 0x5E, 0x208D
    mov64 r0, 0
    exit

; sub 8: Drain acct[0] down to 1 lamport (keeping data_len=32 -> InsufficientFundsForRent at post-tx!)
ae_s8_rent_drain:
    LOAD_ACCT_PTR r5, 1             ; recipient
    ldxdw r1, [r6+ACC_LAMPORTS]
    add64 r1, -1                    ; amount = lamports - 1
    stdw  [r6+ACC_LAMPORTS], 1      ; leave 1 lamport (below rent-exempt minimum!)
    ldxdw r2, [r5+ACC_LAMPORTS]
    add64 r2, r1
    stxdw [r5+ACC_LAMPORTS], r2
    mov64 r0, 0
    exit

; sub 9: 1-byte realloc write into acct[0]'s unexpanded padding (used to hit 20 MiB tx-wide realloc cap!)
ae_s9_1b_realloc:
    mov64 r1, r7
    add64 r1, r8
    mov64 r2, 0x55
    mov64 r3, 1
    syscall sol_memset_
    add64 r8, 1
    stxdw [r6+ACC_DATA_LEN], r8
    mov64 r0, 0
    exit

; sub 10: Verify VM entrypoint ABI registers r2..r5 & direct_account_pointers_in_program_input!
;   Expects r2 == H_DATA_PTR, r3 == H_DATA_LEN, r5 == H_ACCT_CNT,
;   r4 == align_up(H_PROG_ID + 32, 16), and for all i < acct_cnt: *(u64*)(r4 + 8*i) == H_ACCT_PTRS[i]!
ae_s10_entry_abi:
    lddw  r1, MM_HEAP
    ldxdw r2, [r1+H_ENTRY_R2]
    ldxdw r3, [r1+H_DATA_PTR]
    EXPECT_EQ_REG r2, r3, 0x2090    ; r2 == instruction_data_offset

    ldxdw r2, [r1+H_ENTRY_R3]
    ldxdw r3, [r1+H_DATA_LEN]
    EXPECT_EQ_REG r2, r3, 0x2091    ; r3 == instruction_data_len

    ldxdw r2, [r1+H_ENTRY_R5]
    ldxdw r5, [r1+H_ACCT_CNT]
    EXPECT_EQ_REG r2, r5, 0x2092    ; r5 == acct_cnt

    ; Expected account_pointers_offset = align_up(H_PROG_ID + 32, 16)
    ldxdw r3, [r1+H_PROG_ID]
    add64 r3, 32
    add64 r3, 15
    and64 r3, -16
    ldxdw r4, [r1+H_ENTRY_R4]
    EXPECT_EQ_REG r4, r3, 0x2093    ; r4 == account_pointers_offset

    ; Verify every direct pointer in *(u64*)(r4 + 8*i) matches H_ACCT_PTRS[i] (incl. duplicates!)
    mov64 r6, 0
ae_s10_loop:
    jge   r6, r5, ae_s10_ok
    mov64 r7, r6
    lsh64 r7, 3
    mov64 r8, r4
    add64 r8, r7
    ldxdw r2, [r8+0]                ; direct_ptrs[i]
    mov64 r8, r1
    add64 r8, H_ACCT_PTRS
    add64 r8, r7
    ldxdw r3, [r8+0]                ; parsed H_ACCT_PTRS[i]
    EXPECT_EQ_REG r2, r3, 0x2094
    add64 r6, 1
    ja    ae_s10_loop
ae_s10_ok:
    mov64 r0, 0
    exit
