; ============================================================================
; runtime_pda_cpi.s — PDA derivation, PDA-signed CPI (C & Rust ABIs),
;                     return data, realloc sync, cross-version & recursive CPI
; Error codes: 0x2101..0x21FF
; ============================================================================

; Scratch offsets relative to MM_HEAP + H_SCRATCH (0x300001000)
.equ S_PDA_OUT,        0x000      ; 32 bytes
.equ S_PDA_OUT2,       0x020      ; 32 bytes
.equ S_BUMP,           0x040      ; 1 byte (aligned to 8)
.equ S_SEED_SLICES,    0x050      ; fd_vm_vec_t[2] (32 bytes)
.equ S_SIGNERS_OUTER,  0x070      ; fd_vm_vec_t[1] (16 bytes)
.equ S_CPI_INSTR,      0x080      ; SolInstruction (40B) or RustInstruction (80B)
.equ S_CPI_METAS,      0x100      ; SolAccountMeta[2] (32B) or RustAccountMeta[2] (68B)
.equ S_CPI_INFOS,      0x180      ; SolAccountInfo[2] (112B) or RustAccountInfo[2] (96B)
.equ S_RUST_BOXES,     0x200      ; 2 x (32B lamports Rc + 40B data Rc = 80B stride)
.equ S_RETDATA_BUF,    0x300      ; 64 bytes
.equ S_RETDATA_PID,    0x340      ; 32 bytes
.equ S_MEMCMP_OUT,     0x360      ; 4 bytes (s32)
.equ S_RECURSE_DATA,   0x380      ; 8 bytes

.text

; ----------------------------------------------------------------------------
; CMD_PDA_VERIFY (0x20)
;   acct[0]: expected PDA account
;   data:    [0x20, seed_bytes...]
;   1. Calls sol_try_find_program_address([seed], program_id) -> (pda, bump)
;   2. Verifies pda == acct[0].pubkey via sol_memcmp_
;   3. Calls sol_create_program_address([seed, bump], program_id) -> pda2
;   4. Verifies pda2 == pda
;   5. Sets return data = [bump, pda[0..32]] (33 bytes)
; ----------------------------------------------------------------------------
cmd_pda_verify:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 1, pda_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 1, pda_err_data

    ldxdw r3, [r6+H_DATA_PTR]
    add64 r3, 1                     ; seed_ptr = data + 1
    add64 r2, -1                    ; seed_len = data_len - 1

    lddw r7, MM_HEAP + H_SCRATCH    ; r7 = scratch base
    ; seed_slices[0] = {seed_ptr, seed_len}
    stxdw [r7+S_SEED_SLICES+0], r3
    stxdw [r7+S_SEED_SLICES+8], r2

    ; Call sol_try_find_program_address(seeds, 1, prog_id, pda_out, bump_out)
    mov64 r1, r7
    add64 r1, S_SEED_SLICES
    mov64 r2, 1
    ldxdw r3, [r6+H_PROG_ID]
    mov64 r4, r7
    add64 r4, S_PDA_OUT
    mov64 r5, r7
    add64 r5, S_BUMP
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x2101

    ; Compare pda_out == acct[0].pubkey via sol_memcmp_
    mov64 r1, r7
    add64 r1, S_PDA_OUT
    LOAD_ACCT_PTR r2, 0
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    mov64 r4, r7
    add64 r4, S_MEMCMP_OUT
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x2102
    ldxw r1, [r7+S_MEMCMP_OUT]
    EXPECT_EQ r1, 0, 0x2103

    ; seed_slices[1] = {&S_BUMP, 1}
    mov64 r1, r7
    add64 r1, S_BUMP
    stxdw [r7+S_SEED_SLICES+16], r1
    stdw [r7+S_SEED_SLICES+24], 1

    ; Call sol_create_program_address(seeds, 2, prog_id, pda_out2)
    mov64 r1, r7
    add64 r1, S_SEED_SLICES
    mov64 r2, 2
    ldxdw r3, [r6+H_PROG_ID]
    mov64 r4, r7
    add64 r4, S_PDA_OUT2
    syscall sol_create_program_address
    EXPECT_EQ r0, 0, 0x2104

    ; Compare pda_out == pda_out2
    mov64 r1, r7
    add64 r1, S_PDA_OUT
    mov64 r2, r7
    add64 r2, S_PDA_OUT2
    mov64 r3, 32
    mov64 r4, r7
    add64 r4, S_MEMCMP_OUT
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x2105
    ldxw r1, [r7+S_MEMCMP_OUT]
    EXPECT_EQ r1, 0, 0x2106

    ; Build 33-byte return data [bump, pda[0..32]] at S_RETDATA_BUF
    ldxb r1, [r7+S_BUMP]
    stxb [r7+S_RETDATA_BUF], r1
    mov64 r1, r7
    add64 r1, S_RETDATA_BUF + 1
    mov64 r2, r7
    add64 r2, S_PDA_OUT
    mov64 r3, 32
    syscall sol_memcpy_
    EXPECT_EQ r0, 0, 0x2107

    mov64 r1, r7
    add64 r1, S_RETDATA_BUF
    mov64 r2, 33
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x2108

    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; Helper: prepare_pda_signer(r1 = seed_ptr, r2 = seed_len)
;   If seed_len == 0: sets S_SIGNERS_OUTER unused and returns r0 = 0 (cnt = 0)
;   If seed_len > 0:  derives bump, populates S_SEED_SLICES[0..1] and
;                     S_SIGNERS_OUTER[0] = {S_SEED_SLICES, 2}, returns r0 = 1
; ----------------------------------------------------------------------------
prepare_pda_signer:
    jeq r2, 0, prep_signer_none
    lddw r6, MM_HEAP
    lddw r7, MM_HEAP + H_SCRATCH
    stxdw [r7+S_SEED_SLICES+0], r1
    stxdw [r7+S_SEED_SLICES+8], r2

    mov64 r1, r7
    add64 r1, S_SEED_SLICES
    mov64 r2, 1
    ldxdw r3, [r6+H_PROG_ID]
    mov64 r4, r7
    add64 r4, S_PDA_OUT
    mov64 r5, r7
    add64 r5, S_BUMP
    syscall sol_try_find_program_address
    jne r0, 0, prep_signer_err

    mov64 r1, r7
    add64 r1, S_BUMP
    stxdw [r7+S_SEED_SLICES+16], r1
    stdw [r7+S_SEED_SLICES+24], 1

    mov64 r1, r7
    add64 r1, S_SEED_SLICES
    stxdw [r7+S_SIGNERS_OUTER+0], r1
    stdw [r7+S_SIGNERS_OUTER+8], 2
    mov64 r0, 1
    exit

prep_signer_none:
    mov64 r0, 0
    exit

prep_signer_err:
    lddw r0, -1
    exit

; ----------------------------------------------------------------------------
; Helper: fill_c_account_info(r1 = dst_info_ptr, r2 = acct_idx)
;   Populates a 56-byte fd_vm_c_account_info_t for account[acct_idx]
; ----------------------------------------------------------------------------
fill_c_account_info:
    lddw r3, MM_HEAP
    mov64 r4, r2
    lsh64 r4, 3
    add64 r4, r3
    ldxdw r5, [r4+H_ACCT_PTRS]      ; r5 = acct_ptr
    ldxdw r4, [r4+H_RENT_PTRS]      ; r4 = rent_ptr

    ; pubkey_addr (+0)
    mov64 r3, r5
    add64 r3, ACC_PUBKEY
    stxdw [r1+0], r3
    ; lamports_addr (+8)
    mov64 r3, r5
    add64 r3, ACC_LAMPORTS
    stxdw [r1+8], r3
    ; data_sz (+16)
    ldxdw r3, [r5+ACC_DATA_LEN]
    stxdw [r1+16], r3
    ; data_addr (+24)
    mov64 r3, r5
    add64 r3, ACC_DATA
    stxdw [r1+24], r3
    ; owner_addr (+32)
    mov64 r3, r5
    add64 r3, ACC_OWNER
    stxdw [r1+32], r3
    ; rent_epoch (+40)
    ldxdw r3, [r4+0]
    stxdw [r1+40], r3
    ; is_signer (+48), is_writable (+49), executable (+50), padding (+51..55)
    stdw [r1+48], 0
    ldxb r3, [r5+ACC_IS_SIGNER]
    stxb [r1+48], r3
    ldxb r3, [r5+ACC_IS_WRITABLE]
    stxb [r1+49], r3
    ldxb r3, [r5+ACC_EXECUTABLE]
    stxb [r1+50], r3
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_CPI_C_SIGNED (0x21)
;   acct[0]: PDA (or first account, passed as is_signer=(seed_len>0 || orig), is_writable=1)
;   acct[1]: second account (e.g. recipient / data account)
;   acct[2]: target callee program account
;   data: [0x21, seed_len:u8, num_callee_accts:u8 (1|2), flags:u8,
;          seed[seed_len], callee_ix_data...]
;     flags bit 0: verify 8-byte return data magic 0xDEADBEEF... from callee
;     flags bit 1: pre-write 0xA5 to acct[1].data[0] before CPI
;     flags bit 2: verify acct[1].data_len grew after CPI & last byte == 0x5A
; ----------------------------------------------------------------------------
cmd_cpi_c_signed:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 3, pda_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 4, pda_err_data

    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r8, [r7+1]                 ; r8 = seed_len
    mov64 r3, r8
    add64 r3, 4
    jlt r2, r3, pda_err_data

    ; Optional pre-CPI write (flags bit 1) to acct[1].data[0] = 0xA5
    ldxb r4, [r7+3]                 ; flags
    jset r4, 2, cpi_c_prewrite
    ja cpi_c_after_prewrite
cpi_c_prewrite:
    LOAD_ACCT_PTR r5, 1
    stb [r5+ACC_DATA], 0xA5
cpi_c_after_prewrite:

    ; Save pre-CPI acct[1].data_len in S_MEMCMP_OUT (reusing unused 8B slot at +0x360)
    lddw r9, MM_HEAP + H_SCRATCH
    LOAD_ACCT_PTR r5, 1
    ldxdw r1, [r5+ACC_DATA_LEN]
    stxdw [r9+S_MEMCMP_OUT], r1

    ; Prepare PDA signer seeds if seed_len > 0
    mov64 r1, r7
    add64 r1, 4                     ; seed_ptr
    mov64 r2, r8                    ; seed_len
    call prepare_pda_signer
    jeq r0, -1, pda_err_signer
    mov64 r6, r0                    ; r6 = signers_seeds_cnt (0 or 1)

    ; Re-load scratch base into r9 (r9 was preserved, r7 preserved!)
    lddw r9, MM_HEAP + H_SCRATCH

    ; Build SolAccountMeta[0] at S_CPI_METAS + 0 (16 bytes)
    LOAD_ACCT_PTR r1, 0
    mov64 r2, r1
    add64 r2, ACC_PUBKEY
    stxdw [r9+S_CPI_METAS+0], r2    ; pubkey_addr
    stdw [r9+S_CPI_METAS+8], 0
    ldxb r3, [r1+ACC_IS_WRITABLE]
    stxb [r9+S_CPI_METAS+8], r3     ; is_writable
    ldxb r3, [r1+ACC_IS_SIGNER]
    or64 r3, r6                     ; is_signer = orig_signer | (seed_len > 0)
    stxb [r9+S_CPI_METAS+9], r3

    ; Build SolAccountMeta[1] at S_CPI_METAS + 16 (16 bytes)
    LOAD_ACCT_PTR r1, 1
    mov64 r2, r1
    add64 r2, ACC_PUBKEY
    stxdw [r9+S_CPI_METAS+16], r2
    stdw [r9+S_CPI_METAS+24], 0
    ldxb r3, [r1+ACC_IS_WRITABLE]
    stxb [r9+S_CPI_METAS+24], r3
    ldxb r3, [r1+ACC_IS_SIGNER]
    stxb [r9+S_CPI_METAS+25], r3

    ; Build SolAccountInfo[0..2] (pass acct[0], acct[1], acct[2])
    mov64 r1, r9
    add64 r1, S_CPI_INFOS + 0
    mov64 r2, 0
    call fill_c_account_info

    mov64 r1, r9
    add64 r1, S_CPI_INFOS + 56
    mov64 r2, 1
    call fill_c_account_info

    ; Build SolInstruction at S_CPI_INSTR (40 bytes)
    LOAD_ACCT_PTR r1, 2             ; acct[2] = callee program
    add64 r1, ACC_PUBKEY
    stxdw [r9+S_CPI_INSTR+0], r1    ; program_id_addr
    mov64 r2, r9
    add64 r2, S_CPI_METAS
    stxdw [r9+S_CPI_INSTR+8], r2    ; accounts_addr
    ldxb r3, [r7+2]                 ; num_callee_accts (1 or 2)
    stxdw [r9+S_CPI_INSTR+16], r3   ; accounts_len
    mov64 r4, r7
    add64 r4, 4
    add64 r4, r8                    ; callee_data_ptr = data + 4 + seed_len
    stxdw [r9+S_CPI_INSTR+24], r4   ; data_addr
    lddw r5, MM_HEAP
    ldxdw r5, [r5+H_DATA_LEN]
    add64 r5, -4
    sub64 r5, r8                    ; callee_data_len = data_len - 4 - seed_len
    stxdw [r9+S_CPI_INSTR+32], r5   ; data_len

    ; Invoke sol_invoke_signed_c(instr, infos, 2, signers_outer, signers_cnt)
    mov64 r1, r9
    add64 r1, S_CPI_INSTR
    mov64 r2, r9
    add64 r2, S_CPI_INFOS
    mov64 r3, 2
    mov64 r4, r9
    add64 r4, S_SIGNERS_OUTER
    mov64 r5, r6
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2110

    ; Post-CPI checks based on flags = [r7+3]
    ldxb r6, [r7+3]
    call verify_post_cpi_flags
    exit

; ----------------------------------------------------------------------------
; Helper: fill_rust_account_info(r1 = dst_info_ptr, r2 = acct_idx, r3 = box_ptr)
;   Populates 48-byte fd_vm_rust_account_info_t + 72 bytes of Rc<RefCell> boxes
; ----------------------------------------------------------------------------
fill_rust_account_info:
    lddw r4, MM_HEAP
    mov64 r5, r2
    lsh64 r5, 3
    add64 r5, r4
    ldxdw r4, [r5+H_ACCT_PTRS]      ; r4 = acct_ptr
    ldxdw r5, [r5+H_RENT_PTRS]      ; r5 = rent_ptr

    ; Lamports Rc<RefCell<&mut u64>> at box_ptr + 0 (32 bytes)
    stdw [r3+0], 1                  ; strong = 1
    stdw [r3+8], 1                  ; weak = 1
    stdw [r3+16], 0                 ; borrow = 0
    mov64 r2, r4
    add64 r2, ACC_LAMPORTS
    stxdw [r3+24], r2               ; addr = acct + ACC_LAMPORTS

    ; Data Rc<RefCell<&mut [u8]>> at box_ptr + 32 (40 bytes)
    stdw [r3+32], 1                 ; strong = 1
    stdw [r3+40], 1                 ; weak = 1
    stdw [r3+48], 0                 ; borrow = 0
    mov64 r2, r4
    add64 r2, ACC_DATA
    stxdw [r3+56], r2               ; addr = acct + ACC_DATA
    ldxdw r2, [r4+ACC_DATA_LEN]
    stxdw [r3+64], r2               ; len = acct.data_len

    ; fd_vm_rust_account_info_t (48 bytes)
    mov64 r2, r4
    add64 r2, ACC_PUBKEY
    stxdw [r1+0], r2                ; pubkey_addr
    stxdw [r1+8], r3                ; lamports_box_addr
    mov64 r2, r3
    add64 r2, 32
    stxdw [r1+16], r2               ; data_box_addr
    mov64 r2, r4
    add64 r2, ACC_OWNER
    stxdw [r1+24], r2               ; owner_addr
    ldxdw r2, [r5+0]
    stxdw [r1+32], r2               ; rent_epoch
    stdw [r1+40], 0
    ldxb r2, [r4+ACC_IS_SIGNER]
    stxb [r1+40], r2                ; is_signer
    ldxb r2, [r4+ACC_IS_WRITABLE]
    stxb [r1+41], r2                ; is_writable
    ldxb r2, [r4+ACC_EXECUTABLE]
    stxb [r1+42], r2                ; executable
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_CPI_RUST_SIGNED (0x22)
;   Same interface as CMD_CPI_C_SIGNED, but uses Rust ABI (sol_invoke_signed_rust)!
; ----------------------------------------------------------------------------
cmd_cpi_rust_signed:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 3, pda_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 4, pda_err_data

    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r8, [r7+1]                 ; r8 = seed_len
    mov64 r3, r8
    add64 r3, 4
    jlt r2, r3, pda_err_data

    ; Optional pre-CPI write (flags bit 1)
    ldxb r4, [r7+3]
    jset r4, 2, cpi_r_prewrite
    ja cpi_r_after_prewrite
cpi_r_prewrite:
    LOAD_ACCT_PTR r5, 1
    stb [r5+ACC_DATA], 0xA5
cpi_r_after_prewrite:

    ; Save pre-CPI acct[1].data_len
    lddw r9, MM_HEAP + H_SCRATCH
    LOAD_ACCT_PTR r5, 1
    ldxdw r1, [r5+ACC_DATA_LEN]
    stxdw [r9+S_MEMCMP_OUT], r1

    ; Prepare PDA signer seeds
    mov64 r1, r7
    add64 r1, 4
    mov64 r2, r8
    call prepare_pda_signer
    jeq r0, -1, pda_err_signer
    mov64 r6, r0                    ; r6 = signers_seeds_cnt

    lddw r9, MM_HEAP + H_SCRATCH

    ; Build RustAccountMeta[0] at S_CPI_METAS + 0 (34 bytes: pubkey[32], is_signer, is_writable)
    mov64 r1, r9
    add64 r1, S_CPI_METAS + 0
    LOAD_ACCT_PTR r2, 0
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    syscall sol_memcpy_
    LOAD_ACCT_PTR r1, 0
    ldxb r2, [r1+ACC_IS_SIGNER]
    or64 r2, r6
    stxb [r9+S_CPI_METAS+32], r2    ; is_signer
    ldxb r2, [r1+ACC_IS_WRITABLE]
    stxb [r9+S_CPI_METAS+33], r2    ; is_writable

    ; Build RustAccountMeta[1] at S_CPI_METAS + 34 (34 bytes)
    mov64 r1, r9
    add64 r1, S_CPI_METAS + 34
    LOAD_ACCT_PTR r2, 1
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    syscall sol_memcpy_
    LOAD_ACCT_PTR r1, 1
    ldxb r2, [r1+ACC_IS_SIGNER]
    stxb [r9+S_CPI_METAS+66], r2    ; is_signer
    ldxb r2, [r1+ACC_IS_WRITABLE]
    stxb [r9+S_CPI_METAS+67], r2    ; is_writable

    ; Build RustAccountInfo[0] (48B) + boxes (80B stride)
    mov64 r1, r9
    add64 r1, S_CPI_INFOS + 0
    mov64 r2, 0
    mov64 r3, r9
    add64 r3, S_RUST_BOXES + 0
    call fill_rust_account_info

    ; Build RustAccountInfo[1] (48B) + boxes
    mov64 r1, r9
    add64 r1, S_CPI_INFOS + 48
    mov64 r2, 1
    mov64 r3, r9
    add64 r3, S_RUST_BOXES + 80
    call fill_rust_account_info

    ; Build RustInstruction at S_CPI_INSTR (80 bytes)
    ;   accounts Vec (addr, cap, len) @ +0, +8, +16
    mov64 r1, r9
    add64 r1, S_CPI_METAS
    stxdw [r9+S_CPI_INSTR+0], r1
    ldxb r2, [r7+2]                 ; num_callee_accts
    stxdw [r9+S_CPI_INSTR+8], r2
    stxdw [r9+S_CPI_INSTR+16], r2
    ;   data Vec (addr, cap, len) @ +24, +32, +40
    mov64 r3, r7
    add64 r3, 4
    add64 r3, r8
    stxdw [r9+S_CPI_INSTR+24], r3
    lddw r4, MM_HEAP
    ldxdw r4, [r4+H_DATA_LEN]
    add64 r4, -4
    sub64 r4, r8
    stxdw [r9+S_CPI_INSTR+32], r4
    stxdw [r9+S_CPI_INSTR+40], r4
    ;   pubkey[32] @ +48 (inline callee program id)
    mov64 r1, r9
    add64 r1, S_CPI_INSTR + 48
    LOAD_ACCT_PTR r2, 2
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    syscall sol_memcpy_

    ; Invoke sol_invoke_signed_rust
    mov64 r1, r9
    add64 r1, S_CPI_INSTR
    mov64 r2, r9
    add64 r2, S_CPI_INFOS
    mov64 r3, 2
    mov64 r4, r9
    add64 r4, S_SIGNERS_OUTER
    mov64 r5, r6
    syscall sol_invoke_signed_rust
    EXPECT_EQ r0, 0, 0x2111

    ldxb r6, [r7+3]
    call verify_post_cpi_flags
    exit

; ----------------------------------------------------------------------------
; Helper: verify_post_cpi_flags(r6 = flags)
;   bit 0 (1): verify return data has length 8, magic 0xDEADBEEF, and callee pid
;   bit 2 (4): verify acct[1].data_len grew vs saved pre-CPI len & tail == 0x5A
; ----------------------------------------------------------------------------
verify_post_cpi_flags:
    lddw r7, MM_HEAP + H_SCRATCH

    jset r6, 1, vpc_check_retdata
    ja vpc_after_retdata
vpc_check_retdata:
    mov64 r1, r7
    add64 r1, S_RETDATA_BUF
    mov64 r2, 64
    mov64 r3, r7
    add64 r3, S_RETDATA_PID
    syscall sol_get_return_data
    EXPECT_EQ r0, 8, 0x2120

    ; Check leading 4 bytes == 0xEFBEADDE (little-endian of [DE, AD, BE, EF])
    ldxw r1, [r7+S_RETDATA_BUF]
    EXPECT_EQ r1, 0xEFBEADDE, 0x2121

    ; Verify return data program_id == acct[2].pubkey
    mov64 r1, r7
    add64 r1, S_RETDATA_PID
    LOAD_ACCT_PTR r2, 2
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    mov64 r4, r7
    add64 r4, S_RETDATA_BUF + 32
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x2122
    ldxw r1, [r7+S_RETDATA_BUF+32]
    EXPECT_EQ r1, 0, 0x2123

vpc_after_retdata:
    jset r6, 4, vpc_check_realloc
    ja vpc_done
vpc_check_realloc:
    ldxdw r2, [r7+S_MEMCMP_OUT]     ; pre-CPI data_len
    LOAD_ACCT_PTR r3, 1
    ldxdw r4, [r3+ACC_DATA_LEN]     ; post-CPI data_len (updated by runtime!)
    jle r4, r2, vpc_err_realloc
    ; Verify tail byte written by callee is visible in caller memory!
    mov64 r5, r3
    add64 r5, ACC_DATA
    add64 r5, r4
    add64 r5, -1
    ldxb r1, [r5+0]
    EXPECT_EQ r1, 0x5A, 0x2124

vpc_done:
    mov64 r0, 0
    exit

vpc_err_realloc:
    RET_ERR 0x2125

; ----------------------------------------------------------------------------
; CMD_CPI_CALLEE_CHECK (0x23)
;   Callee target for CPI tests (works cross-version too!).
;   data: [0x23, check_flags:u8, grow_bytes:u8]
;     check_flags bit 0 (1): assert acct[0].is_signer == 1
;     check_flags bit 1 (2): assert acct[1].data[0] == 0xA5, overwrite with
;                            stack_height, and grow acct[1] by grow_bytes
;                            writing 0x5A to the new tail byte!
;   Always sets 8-byte return data:
;     [0xDE, 0xAD, 0xBE, 0xEF, SBPF_VERSION, stack_height, acct0_is_signer, 0x42]
; ----------------------------------------------------------------------------
cmd_cpi_callee_check:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 1, pda_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 3, pda_err_data

    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r8, [r7+1]                 ; check_flags

    LOAD_ACCT_PTR r1, 0
    ldxb r2, [r1+ACC_IS_SIGNER]
    jset r8, 1, callee_chk_signer
    ja callee_after_signer
callee_chk_signer:
    EXPECT_EQ r2, 1, 0x2130
callee_after_signer:
    ; Save acct0.is_signer in heap scratch
    lddw r6, MM_HEAP + H_SCRATCH
    stxb [r6+S_RETDATA_BUF+6], r2

    ; Get stack height
    syscall sol_get_stack_height
    mov64 r9, r0                    ; r9 = stack_height
    stxb [r6+S_RETDATA_BUF+5], r9

    ; Optional acct[1] check + mutate + realloc
    jset r8, 2, callee_do_acct1
    ja callee_set_retdata
callee_do_acct1:
    LOAD_ACCT_PTR r1, 1
    ldxb r2, [r1+ACC_DATA]
    EXPECT_EQ r2, 0xA5, 0x2131      ; verify caller pre-CPI write visible! (note: EXPECT_EQ clobbers r9)
    ldxb r2, [r6+S_RETDATA_BUF+5]   ; reload saved stack_height
    stxb [r1+ACC_DATA], r2          ; write stack_height back

    ldxb r3, [r7+2]                 ; grow_bytes
    jeq r3, 0, callee_set_retdata
    ldxdw r4, [r1+ACC_DATA_LEN]
    add64 r4, r3
    stxdw [r1+ACC_DATA_LEN], r4     ; grow acct[1]
    mov64 r5, r1
    add64 r5, ACC_DATA
    add64 r5, r4
    add64 r5, -1
    stb [r5+0], 0x5A                ; write 0x5A at new tail

callee_set_retdata:
    stb [r6+S_RETDATA_BUF+0], 0xDE
    stb [r6+S_RETDATA_BUF+1], 0xAD
    stb [r6+S_RETDATA_BUF+2], 0xBE
    stb [r6+S_RETDATA_BUF+3], 0xEF
    stb [r6+S_RETDATA_BUF+4], SBPF_VERSION
    ; +5 = stack_height, +6 = acct0.is_signer (already written)
    stb [r6+S_RETDATA_BUF+7], 0x42

    mov64 r1, r6
    add64 r1, S_RETDATA_BUF
    mov64 r2, 8
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x2132

    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_CPI_RECURSE (0x24)
;   acct[0]: writable data account (>= 8 bytes)
;   acct[1]: executable callee program (self or another SBPF version!)
;   data:    [0x24, depth_remaining:u8]
;   Writes stack_height into acct[0].data[stack_height - 1], then recurses
;   while depth_remaining > 0.
; ----------------------------------------------------------------------------
cmd_cpi_recurse:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 2, pda_err_accts
    ldxdw r2, [r6+H_DATA_LEN]
    jlt r2, 2, pda_err_data

    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r8, [r7+1]                 ; depth_remaining

    syscall sol_get_stack_height
    mov64 r2, r0                    ; stack_height (1..4)
    LOAD_ACCT_PTR r1, 0
    add64 r1, ACC_DATA
    add64 r1, r2
    add64 r1, -1
    stxb [r1+0], r2                 ; record stack_height at data[height-1]

    jeq r8, 0, cpi_rec_done

    ; Prepare recursive CPI to acct[1] with [CMD_CPI_RECURSE, depth_remaining - 1]
    lddw r9, MM_HEAP + H_SCRATCH
    stb [r9+S_RECURSE_DATA+0], CMD_CPI_RECURSE
    add64 r8, -1
    stxb [r9+S_RECURSE_DATA+1], r8

    ; SolAccountMeta[0] = acct[0] (writable), SolAccountMeta[1] = acct[1] (readonly)
    LOAD_ACCT_PTR r1, 0
    add64 r1, ACC_PUBKEY
    stxdw [r9+S_CPI_METAS+0], r1
    stdw [r9+S_CPI_METAS+8], 0
    stb [r9+S_CPI_METAS+8], 1       ; is_writable = 1

    LOAD_ACCT_PTR r1, 1
    add64 r1, ACC_PUBKEY
    stxdw [r9+S_CPI_METAS+16], r1
    stdw [r9+S_CPI_METAS+24], 0     ; readonly, non-signer

    ; SolAccountInfo[0..1]
    mov64 r1, r9
    add64 r1, S_CPI_INFOS + 0
    mov64 r2, 0
    call fill_c_account_info

    mov64 r1, r9
    add64 r1, S_CPI_INFOS + 56
    mov64 r2, 1
    call fill_c_account_info

    ; SolInstruction
    LOAD_ACCT_PTR r1, 1
    add64 r1, ACC_PUBKEY
    stxdw [r9+S_CPI_INSTR+0], r1
    mov64 r2, r9
    add64 r2, S_CPI_METAS
    stxdw [r9+S_CPI_INSTR+8], r2
    stdw [r9+S_CPI_INSTR+16], 2
    mov64 r3, r9
    add64 r3, S_RECURSE_DATA
    stxdw [r9+S_CPI_INSTR+24], r3
    stdw [r9+S_CPI_INSTR+32], 2

    mov64 r1, r9
    add64 r1, S_CPI_INSTR
    mov64 r2, r9
    add64 r2, S_CPI_INFOS
    mov64 r3, 2
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2140

cpi_rec_done:
    mov64 r0, 0
    exit

pda_err_accts:
    RET_ERR 0x21F1
pda_err_data:
    RET_ERR 0x21F2
pda_err_signer:
    RET_ERR 0x21F3

; ============================================================================
; CPI Return Data Edge Cases (CMD_RETDATA_EDGE = 0x25, CMD_RETDATA_FAULT = 0x26)
; Error codes: 0x2150..0x219F
; ============================================================================

.rodata
.align 8
ro_rd_edge_ok:
    .ascii "EDGE_OK!"               ; 8 bytes
ro_rd_caller:
    .ascii "CALLER_DATA"            ; 11 bytes
ro_rd_pre_b:
    .ascii "PRE_B"                  ; 5 bytes
ro_rd_from_b:
    .ascii "FROM_B"                 ; 6 bytes
ro_rd_from_c:
    .ascii "FROM_C"                 ; 6 bytes

.equ S_RD_SRC, 0x400                ; 1025+ bytes
.equ S_RD_DST, 0x900                ; 1024+ bytes
.equ S_RD_PID, 0xD40                ; 32 bytes
.equ S_RD_CMP, 0xD60                ; 4 bytes
.equ S_RD_IXD, 0xD80                ; 16 bytes

.text

; ----------------------------------------------------------------------------
; CMD_RETDATA_EDGE (0x25)
;   data[1] = sub:
;     0: self-contained edge cases (empty on entry, max 1024B, sz=0 with NULL
;        and overlapping dst==pid, truncation preserving tail, full 1024B match,
;        clear with src=NULL/sz=0, get-after-clear leaves dst/pid untouched).
;        If data_len >= 3 && data[2] != 0, leaves "EDGE_OK!" for sibling ix test.
;     1: CPI clear-on-entry (acct[0] = callee prog): sets "CALLER_DATA", invokes
;        callee CMD_NOOP, asserts sol_get_return_data returns 0 afterwards.
;     2: 3-level nested CPI A -> B -> C (data[2] = role 0/1/2, data[3] = overwrite):
;        role 0 (A): acct[0]=B, acct[1]=C; invokes B; checks "FROM_C"+pid(C) or
;                    "FROM_B"+pid(B) depending on overwrite flag.
;        role 1 (B): acct[0]=C; sets "PRE_B", invokes C, checks "FROM_C"+pid(C),
;                    optionally overwrites with "FROM_B".
;        role 2 (C): asserts return_data==0 on entry, sets "FROM_C".
; ----------------------------------------------------------------------------
cmd_retdata_edge:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_DATA_LEN]
    mov64 r2, 0
    jlt r1, 2, rd_edge_dispatch
    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r2, [r7+1]

rd_edge_dispatch:
    jeq r2, 0, rd_edge_sub0
    jeq r2, 1, rd_edge_sub1
    jeq r2, 2, rd_edge_sub2
    RET_ERR 0x2150

; --- sub 0: self-contained return data edge cases ---
rd_edge_sub0:
    lddw r7, MM_HEAP + H_SCRATCH

    ; 1. Return data MUST be empty (len == 0) at instruction entry
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 64
    mov64 r3, r7
    add64 r3, S_RD_PID
    syscall sol_get_return_data
    EXPECT_EQ r0, 0, 0x2151

    ; 2. Fill 1024-byte pattern at S_RD_SRC: buf[i] = (i ^ 0x5A) & 0xFF
    mov64 r1, 0
    mov64 r2, r7
    add64 r2, S_RD_SRC
rd_fill_loop:
    jge r1, 1024, rd_fill_done
    mov64 r3, r1
    xor64 r3, 0x5A
    mov64 r4, r2
    add64 r4, r1
    stxb [r4+0], r3
    add64 r1, 1
    ja rd_fill_loop
rd_fill_done:

    ; Set exact max size (1024 bytes)
    mov64 r1, r7
    add64 r1, S_RD_SRC
    mov64 r2, 1024
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x2152

    ; 3. Zero-len get with NULL pointers (dst=0, sz=0, pid=0) -> returns 1024, NO fault!
    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, 0
    syscall sol_get_return_data
    EXPECT_EQ r0, 1024, 0x2153

    ; 4. Zero-len get with overlapping dst == pid -> returns 1024, NO overlap err, sentinel untouched!
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 0xCC
    mov64 r3, 32
    syscall sol_memset_
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 0
    mov64 r3, r1                    ; pid == dst!
    syscall sol_get_return_data
    EXPECT_EQ r0, 1024, 0x2154
    ldxb r1, [r7+S_RD_DST]
    EXPECT_EQ r1, 0xCC, 0x2155

    ; 5. Truncated get (dst_max = 16): returns 1024, copies 16B, tail byte untouched, pid == self
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 0xEE
    mov64 r3, 32
    syscall sol_memset_
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 16
    mov64 r3, r7
    add64 r3, S_RD_PID
    syscall sol_get_return_data
    EXPECT_EQ r0, 1024, 0x2156
    ldxb r1, [r7+S_RD_DST+0]
    EXPECT_EQ r1, 0x5A, 0x2157
    ldxb r1, [r7+S_RD_DST+15]       ; 15 ^ 0x5A == 0x55
    EXPECT_EQ r1, 0x55, 0x2158
    ldxb r1, [r7+S_RD_DST+16]       ; trailing byte MUST be untouched (0xEE)
    EXPECT_EQ r1, 0xEE, 0x2159

    ; Verify pid == current program_id
    mov64 r1, r7
    add64 r1, S_RD_PID
    ldxdw r2, [r6+H_PROG_ID]
    mov64 r3, 32
    mov64 r4, r7
    add64 r4, S_RD_CMP
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x215A
    ldxw r1, [r7+S_RD_CMP]
    EXPECT_EQ r1, 0, 0x215B

    ; 6. Full 1024-byte get & byte-for-byte compare
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 1024
    mov64 r3, r7
    add64 r3, S_RD_PID
    syscall sol_get_return_data
    EXPECT_EQ r0, 1024, 0x215C

    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, r7
    add64 r2, S_RD_SRC
    mov64 r3, 1024
    mov64 r4, r7
    add64 r4, S_RD_CMP
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x215D
    ldxw r1, [r7+S_RD_CMP]
    EXPECT_EQ r1, 0, 0x215E

    ; 7. Clear return data via zero length + NULL pointer (src=0, sz=0)
    mov64 r1, 0
    mov64 r2, 0
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x215F

    ; 8. Get after clear returns 0 and leaves dst & pid untouched (even if overlapping!)
    stb [r7+S_RD_DST], 0x77
    stb [r7+S_RD_PID], 0x88
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 64
    mov64 r3, r7
    add64 r3, S_RD_PID
    syscall sol_get_return_data
    EXPECT_EQ r0, 0, 0x2160
    ldxb r1, [r7+S_RD_DST]
    EXPECT_EQ r1, 0x77, 0x2161
    ldxb r1, [r7+S_RD_PID]
    EXPECT_EQ r1, 0x88, 0x2162

    ; Overlapping dst == pid when return_data.len == 0 MUST also succeed (returns 0)
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 64
    mov64 r3, r1
    syscall sol_get_return_data
    EXPECT_EQ r0, 0, 0x2163

    ; 9. Optionally leave "EDGE_OK!" for a subsequent sibling instruction to check clearing
    ldxdw r1, [r6+H_DATA_LEN]
    jlt r1, 3, rd_sub0_done
    ldxdw r2, [r6+H_DATA_PTR]
    ldxb r3, [r2+2]
    jeq r3, 0, rd_sub0_done
    lddw r1, ro_rd_edge_ok
    mov64 r2, 8
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x2164

rd_sub0_done:
    mov64 r0, 0
    exit

; --- sub 1: CPI entry clears caller's return data even if callee is a NOOP ---
rd_edge_sub1:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 1, pda_err_accts
    lddw r7, MM_HEAP + H_SCRATCH

    ; Set caller return data ("CALLER_DATA", 11B) and verify
    lddw r1, ro_rd_caller
    mov64 r2, 11
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x2165
    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, 0
    syscall sol_get_return_data
    EXPECT_EQ r0, 11, 0x2166

    ; Build 0-account CPI to acct[0] with [CMD_NOOP]
    stb [r7+S_RD_IXD], CMD_NOOP
    LOAD_ACCT_PTR r1, 0
    add64 r1, ACC_PUBKEY
    stxdw [r7+S_CPI_INSTR+0], r1    ; program_id_addr
    mov64 r2, r7
    add64 r2, S_CPI_METAS
    stxdw [r7+S_CPI_INSTR+8], r2    ; accounts_addr (unused since len=0)
    stdw [r7+S_CPI_INSTR+16], 0     ; accounts_len = 0
    mov64 r3, r7
    add64 r3, S_RD_IXD
    stxdw [r7+S_CPI_INSTR+24], r3   ; data_addr = [CMD_NOOP]
    stdw [r7+S_CPI_INSTR+32], 1     ; data_len = 1

    mov64 r1, r7
    add64 r1, S_CPI_INSTR
    mov64 r2, r7
    add64 r2, S_CPI_INFOS
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2167

    ; After NOOP CPI returns, return_data MUST have been cleared to 0!
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 64
    mov64 r3, r7
    add64 r3, S_RD_PID
    syscall sol_get_return_data
    EXPECT_EQ r0, 0, 0x2168

    mov64 r0, 0
    exit

; --- sub 2: 3-level nested CPI A -> B -> C propagation & overwrite ---
rd_edge_sub2:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_DATA_LEN]
    jlt r1, 3, pda_err_data
    ldxdw r8, [r6+H_DATA_PTR]
    ldxb r2, [r8+2]                 ; role: 0=A, 1=B, 2=C
    lddw r7, MM_HEAP + H_SCRATCH

    jeq r2, 0, rd_role_a
    jeq r2, 1, rd_role_b
    jeq r2, 2, rd_role_c
    RET_ERR 0x2169

; Role A: acct[0]=B, acct[1]=C; data[3]=overwrite (0 or 1)
rd_role_a:
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 2, pda_err_accts
    ldxdw r1, [r6+H_DATA_LEN]
    jlt r1, 4, pda_err_data

    ; Child ix data for B: [CMD_RETDATA_EDGE, 2, 1, overwrite]
    stb [r7+S_RD_IXD+0], CMD_RETDATA_EDGE
    stb [r7+S_RD_IXD+1], 2
    stb [r7+S_RD_IXD+2], 1
    ldxb r3, [r8+3]                 ; overwrite flag
    stxb [r7+S_RD_IXD+3], r3

    ; Pass acct[1] (callee C) as readonly account[0] to B
    LOAD_ACCT_PTR r1, 1
    add64 r1, ACC_PUBKEY
    stxdw [r7+S_CPI_METAS+0], r1
    stdw [r7+S_CPI_METAS+8], 0      ; readonly, non-signer

    mov64 r1, r7
    add64 r1, S_CPI_INFOS
    mov64 r2, 1                     ; acct[1]
    call fill_c_account_info

    LOAD_ACCT_PTR r1, 0             ; program = acct[0] (B)
    add64 r1, ACC_PUBKEY
    stxdw [r7+S_CPI_INSTR+0], r1
    mov64 r2, r7
    add64 r2, S_CPI_METAS
    stxdw [r7+S_CPI_INSTR+8], r2
    stdw [r7+S_CPI_INSTR+16], 1
    mov64 r3, r7
    add64 r3, S_RD_IXD
    stxdw [r7+S_CPI_INSTR+24], r3
    stdw [r7+S_CPI_INSTR+32], 4

    mov64 r1, r7
    add64 r1, S_CPI_INSTR
    mov64 r2, r7
    add64 r2, S_CPI_INFOS
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x216A

    ; Read return data after A -> B -> C returns
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 64
    mov64 r3, r7
    add64 r3, S_RD_PID
    syscall sol_get_return_data
    EXPECT_EQ r0, 6, 0x216B

    ldxb r3, [r8+3]                 ; overwrite flag
    jne r3, 0, rd_role_a_expect_b

    ; overwrite == 0 -> expect "FROM_C" and pid == acct[1] (C)
    mov64 r1, r7
    add64 r1, S_RD_DST
    lddw r2, ro_rd_from_c
    mov64 r3, 6
    mov64 r4, r7
    add64 r4, S_RD_CMP
    syscall sol_memcmp_
    ldxw r1, [r7+S_RD_CMP]
    EXPECT_EQ r1, 0, 0x216C

    mov64 r1, r7
    add64 r1, S_RD_PID
    LOAD_ACCT_PTR r2, 1
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    mov64 r4, r7
    add64 r4, S_RD_CMP
    syscall sol_memcmp_
    ldxw r1, [r7+S_RD_CMP]
    EXPECT_EQ r1, 0, 0x216D
    mov64 r0, 0
    exit

rd_role_a_expect_b:
    ; overwrite == 1 -> expect "FROM_B" and pid == acct[0] (B)
    mov64 r1, r7
    add64 r1, S_RD_DST
    lddw r2, ro_rd_from_b
    mov64 r3, 6
    mov64 r4, r7
    add64 r4, S_RD_CMP
    syscall sol_memcmp_
    ldxw r1, [r7+S_RD_CMP]
    EXPECT_EQ r1, 0, 0x216E

    mov64 r1, r7
    add64 r1, S_RD_PID
    LOAD_ACCT_PTR r2, 0
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    mov64 r4, r7
    add64 r4, S_RD_CMP
    syscall sol_memcmp_
    ldxw r1, [r7+S_RD_CMP]
    EXPECT_EQ r1, 0, 0x216F
    mov64 r0, 0
    exit

; Role B: acct[0]=C; sets "PRE_B", invokes C, checks "FROM_C"+pid(C), optional overwrite
rd_role_b:
    ldxdw r1, [r6+H_ACCT_CNT]
    jlt r1, 1, pda_err_accts
    ldxdw r1, [r6+H_DATA_LEN]
    jlt r1, 4, pda_err_data

    lddw r1, ro_rd_pre_b
    mov64 r2, 5
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x2170

    stb [r7+S_RD_IXD+0], CMD_RETDATA_EDGE
    stb [r7+S_RD_IXD+1], 2
    stb [r7+S_RD_IXD+2], 2

    LOAD_ACCT_PTR r1, 0             ; program = acct[0] (C)
    add64 r1, ACC_PUBKEY
    stxdw [r7+S_CPI_INSTR+0], r1
    mov64 r2, r7
    add64 r2, S_CPI_METAS
    stxdw [r7+S_CPI_INSTR+8], r2
    stdw [r7+S_CPI_INSTR+16], 0
    mov64 r3, r7
    add64 r3, S_RD_IXD
    stxdw [r7+S_CPI_INSTR+24], r3
    stdw [r7+S_CPI_INSTR+32], 3

    mov64 r1, r7
    add64 r1, S_CPI_INSTR
    mov64 r2, r7
    add64 r2, S_CPI_INFOS
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2171

    ; Verify B receives "FROM_C" with pid == C
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 64
    mov64 r3, r7
    add64 r3, S_RD_PID
    syscall sol_get_return_data
    EXPECT_EQ r0, 6, 0x2172

    mov64 r1, r7
    add64 r1, S_RD_DST
    lddw r2, ro_rd_from_c
    mov64 r3, 6
    mov64 r4, r7
    add64 r4, S_RD_CMP
    syscall sol_memcmp_
    ldxw r1, [r7+S_RD_CMP]
    EXPECT_EQ r1, 0, 0x2173

    mov64 r1, r7
    add64 r1, S_RD_PID
    LOAD_ACCT_PTR r2, 0
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    mov64 r4, r7
    add64 r4, S_RD_CMP
    syscall sol_memcmp_
    ldxw r1, [r7+S_RD_CMP]
    EXPECT_EQ r1, 0, 0x2174

    ; Optionally overwrite with "FROM_B"
    ldxb r3, [r8+3]
    jeq r3, 0, rd_role_b_done
    lddw r1, ro_rd_from_b
    mov64 r2, 6
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x2175
rd_role_b_done:
    mov64 r0, 0
    exit

; Role C: asserts return_data cleared to 0 on entry, sets "FROM_C"
rd_role_c:
    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, 0
    syscall sol_get_return_data
    EXPECT_EQ r0, 0, 0x2176

    lddw r1, ro_rd_from_c
    mov64 r2, 6
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x2177
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_RETDATA_FAULT (0x26) — Failing return-data edge cases
;   data[1] = sub:
;     0: set_return_data(buf, 1025)          -> ReturnDataTooLarge
;     1: get_return_data(buf, 8, buf + 4)    -> CopyOverlapping
;     2: get_return_data(rodata, 8, pid)     -> AccessViolation
;     3: set_return_data(0x500000000, 8)     -> AccessViolation
; ----------------------------------------------------------------------------
cmd_retdata_fault:
    lddw r6, MM_HEAP
    ldxdw r1, [r6+H_DATA_LEN]
    mov64 r2, 0
    jlt r1, 2, rd_flt_dispatch
    ldxdw r7, [r6+H_DATA_PTR]
    ldxb r2, [r7+1]

rd_flt_dispatch:
    lddw r7, MM_HEAP + H_SCRATCH
    jeq r2, 0, rd_flt_too_large
    jeq r2, 1, rd_flt_overlap
    jeq r2, 2, rd_flt_rodata
    jeq r2, 3, rd_flt_unmapped
    RET_ERR 0x2180

rd_flt_too_large:
    mov64 r1, r7
    add64 r1, S_RD_SRC
    mov64 r2, 1025
    syscall sol_set_return_data
    mov64 r0, 0
    exit

rd_flt_overlap:
    lddw r1, ro_rd_edge_ok
    mov64 r2, 8
    syscall sol_set_return_data
    mov64 r1, r7
    add64 r1, S_RD_DST
    mov64 r2, 8
    mov64 r3, r1
    add64 r3, 4                     ; overlaps [dst, dst+8)!
    syscall sol_get_return_data
    mov64 r0, 0
    exit

rd_flt_rodata:
    lddw r1, ro_rd_edge_ok
    mov64 r2, 8
    syscall sol_set_return_data
    lddw r1, ro_magic_qword           ; non-writable .rodata!
    mov64 r2, 8
    mov64 r3, r7
    add64 r3, S_RD_PID
    syscall sol_get_return_data
    mov64 r0, 0
    exit

rd_flt_unmapped:
    lddw r1, MM_UNMAPPED
    mov64 r2, 8
    syscall sol_set_return_data
    mov64 r0, 0
    exit
