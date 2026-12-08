; ============================================================================
; runtime_mem_edge.s — Direct-mapping realloc padding & syscall memory edge cases
;
; Commands:
;   CMD_SYSCALL_REALLOC_MEM (0x32):
;     [0x32, sub:u8 (0..19), opt bump_len:u8]
;     Requires acct[0]: writable, owned by self, orig_dlen == 128.
;     Starts with UNEXPANDED 10 KiB realloc padding [data+128 .. data+10368).
;     Triggers lazy direct-mapping expansion via EVERY memory-writing syscall
;     that is allowed to target the input region (including same-account
;     src-in-data -> dst-in-realloc-padding and multi-output FD_VM_TRANSLATE_MUT
;     splits), verifies exact syscall output + far padding readability/zeroing,
;     and optionally bumps acct[0].data_len to 192 if bump_len == 1.
;
;   CMD_SYSCALL_REALLOC_FAULT (0x33):
;     [0x33, sub:u8 (0..16)]
;     Verifies all direct-mapping / realloc-padding / syscall restriction faults:
;       0:  Direct VM load from unexpanded realloc padding -> AccessViolation
;       1:  Syscall READ (sol_memcmp_) from unexpanded padding -> AccessViolation
;       2:  Syscall READ (sol_set_return_data) from unexpanded padding -> AccessViolation
;       3:  Zero-len sol_memset_(pad, 0xAA, 0) does NOT expand; then load -> AccessViolation
;       4:  Zero-len sol_memcpy_(pad, data, 0) does NOT expand; then load -> AccessViolation
;       5:  sol_memset_ 1 byte PAST 10 KiB padding -> AccessViolation
;       6:  sol_memset_ spanning end of 10 KiB padding -> AccessViolation
;       7:  sol_memset_ into read-only acct existing data -> AccessViolation
;       8:  sol_memset_ into read-only acct realloc padding -> AccessViolation
;       9:  sol_get_clock_sysvar targeting input/realloc region -> InvalidPointer
;      10:  sol_get_sysvar targeting input/realloc region -> InvalidPointer
;      11:  sol_get_clock_sysvar unaligned heap pointer -> UnalignedPointer
;      12:  sol_memcmp_ unaligned 4B i32 out in unexpanded padding -> UnalignedPointer
;      13:  sol_try_find_program_address overlapping across orig_dlen -> CopyOverlapping
;      14:  sol_memcpy_ overlapping src in data & dst into padding -> CopyOverlapping
;      15:  sol_get_processed_sibling_instruction overlapping in padding -> CopyOverlapping
;      16:  sol_invoke_signed_c account_infos in input/realloc region -> InvalidPointer
; ============================================================================

.rodata
ro_me_abc:
    .ascii "abc"
ro_me_seed:
    .ascii "mpad"
ro_me_clock_id:
    ; SysvarC1ock11111111111111111111111111111111
    .byte 0x06, 0xa7, 0xd5, 0x17, 0x18, 0xc7, 0x74, 0xc9
    .byte 0x28, 0x56, 0x63, 0x98, 0x69, 0x1d, 0x5e, 0xb6
    .byte 0x8b, 0x5e, 0xb8, 0xa3, 0x9b, 0x4b, 0x6d, 0x5c
    .byte 0x73, 0x55, 0x5b, 0x21, 0x00, 0x00, 0x00, 0x00

; Solana secp256k1 test vector #1 (msg_hash[32], sig[64], rec_id=1, pub[64])
ro_me_secp_msg:
    .byte 0xde, 0xa5, 0x66, 0xb6, 0x94, 0x3b, 0xe0, 0xe9
    .byte 0x62, 0x53, 0xc2, 0x21, 0x5b, 0x1b, 0xac, 0x69
    .byte 0xe7, 0xa8, 0x1e, 0xdb, 0x41, 0xc5, 0x02, 0x8b
    .byte 0x4f, 0x5c, 0x45, 0xc5, 0x3b, 0x49, 0x54, 0xd0
ro_me_secp_sig:
    .byte 0x97, 0xa4, 0xee, 0x31, 0xfe, 0x82, 0x65, 0x72
    .byte 0x9f, 0x4a, 0xa6, 0x7d, 0x24, 0xd4, 0xa7, 0x27
    .byte 0xf8, 0xc3, 0x15, 0xa4, 0xc8, 0xf9, 0x80, 0xeb
    .byte 0x4c, 0x4d, 0x4a, 0xfa, 0x6e, 0xc9, 0x42, 0x41
    .byte 0x5d, 0x10, 0xd9, 0xc2, 0x8a, 0x90, 0xe9, 0x92
    .byte 0x9c, 0x52, 0x4b, 0x2c, 0xfb, 0x65, 0xdf, 0xbc
    .byte 0xf6, 0x8c, 0xfd, 0x68, 0xdb, 0x17, 0xf9, 0x5d
    .byte 0x23, 0x5f, 0x96, 0xd8, 0xf0, 0x72, 0x01, 0x2d
ro_me_secp_pub:
    .byte 0x42, 0xcd, 0x27, 0xe4, 0x0f, 0xdf, 0x7c, 0x97
    .byte 0x0a, 0xa2, 0xca, 0x0b, 0x88, 0x5b, 0x96, 0x0f
    .byte 0x8b, 0x62, 0x8a, 0x41, 0xa1, 0x81, 0xe7, 0xe6
    .byte 0x8e, 0x03, 0xea, 0x0b, 0x84, 0x20, 0x58, 0x9b
    .byte 0x32, 0x06, 0xbd, 0x66, 0x2f, 0x75, 0x65, 0xd6
    .byte 0x9d, 0xbd, 0x1d, 0x34, 0x29, 0x6a, 0xd9, 0x35
    .byte 0x38, 0xed, 0x86, 0x9e, 0x99, 0x20, 0x43, 0xc3
    .byte 0xeb, 0xad, 0x65, 0x50, 0xa0, 0x11, 0x6e, 0x5d

.text

; ============================================================================
; CMD_SYSCALL_REALLOC_MEM (0x32)
; ============================================================================
cmd_syscall_realloc_mem:
    FRAME_PUSH 64

    ; Require instr_data_len >= 2 and acct_cnt >= 1
    lddw r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jge r2, 2, me_has_sub
    RET_ERR 0x3201
me_has_sub:
    lddw r1, MM_HEAP + H_ACCT_CNT
    ldxdw r1, [r1+0]
    jge r1, 1, me_has_acct
    RET_ERR 0x3202
me_has_acct:
    LOAD_ACCT_PTR r6, 0             ; r6 = acct[0] header
    mov64 r7, r6
    add64 r7, ACC_DATA              ; r7 = acct[0].data (orig_dlen == 128)
    ldxdw r1, [r6+ACC_DATA_LEN]
    EXPECT_EQ r1, 128, 0x3203

    lddw r8, MM_HEAP + H_SCRATCH    ; r8 = scratch heap base

    ; Read sub = instr_data[1]
    lddw r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb r3, [r1+1]

    jeq r3, 0,  me_s0_memcpy
    jeq r3, 1,  me_s1_memmove
    jeq r3, 2,  me_s2_memset
    jeq r3, 3,  me_s3_memcmp
    jeq r3, 4,  me_s4_sha256
    jeq r3, 5,  me_s5_keccak256
    jeq r3, 6,  me_s6_poseidon
    jeq r3, 7,  me_s7_create_pda
    jeq r3, 8,  me_s8_find_pda
    jeq r3, 9,  me_s9_retdata
    jeq r3, 10, me_s10_secp256k1
    jeq r3, 11, me_s11_big_mod_exp
    jeq r3, 12, me_s12_curve_op
    jeq r3, 13, me_s13_curve_msm
    jeq r3, 14, me_s14_curve_decomp
    jeq r3, 15, me_s15_curve_pair
    jeq r3, 16, me_s16_bn128_op
    jeq r3, 17, me_s17_bn128_comp
    jeq r3, 18, me_s18_sibling
    jeq r3, 19, me_s19_last_byte
    jeq r3, 20, me_s20_sha512
    jeq r3, 21, me_s21_p256_decomp
    RET_ERR 0x32FF

; --- sub 0: sol_memcpy_ (same-account src=data[0..32] -> dst=data[128..160]) ---
me_s0_memcpy:
    ; Stamp known pattern in data[0..32]
    mov64 r1, r7
    mov64 r2, 0x5A
    mov64 r3, 32
    syscall sol_memset_
    stb [r7+0], 0x11
    stb [r7+31], 0x99

    mov64 r1, r7
    add64 r1, 128                   ; dst = unexpanded realloc padding
    mov64 r2, r7                    ; src = same account existing data
    mov64 r3, 32
    syscall sol_memcpy_

    ldxb r1, [r7+128]
    EXPECT_EQ r1, 0x11, 0x3210
    ldxb r1, [r7+129]
    EXPECT_EQ r1, 0x5A, 0x3211
    ldxb r1, [r7+159]
    EXPECT_EQ r1, 0x99, 0x3212
    ldxb r1, [r7+160]
    EXPECT_EQ r1, 0, 0x3213
    ja me_verify_far_pad

; --- sub 1: sol_memmove_ (overlapping across orig_dlen: src=[112..128] -> dst=[120..136]) ---
me_s1_memmove:
    ; Fill data[112..120] = 0xAA, data[120..128] = 0xBB
    mov64 r1, r7
    add64 r1, 112
    mov64 r2, 0xAA
    mov64 r3, 8
    syscall sol_memset_
    mov64 r1, r7
    add64 r1, 120
    mov64 r2, 0xBB
    mov64 r3, 8
    syscall sol_memset_

    mov64 r1, r7
    add64 r1, 120                   ; dst = [120..136] (overlaps src & crosses orig_dlen=128)
    mov64 r2, r7
    add64 r2, 112                   ; src = [112..128] (inside existing data)
    mov64 r3, 16
    syscall sol_memmove_

    ldxb r1, [r7+120]
    EXPECT_EQ r1, 0xAA, 0x3214
    ldxb r1, [r7+127]
    EXPECT_EQ r1, 0xAA, 0x3215
    ldxb r1, [r7+128]
    EXPECT_EQ r1, 0xBB, 0x3216
    ldxb r1, [r7+135]
    EXPECT_EQ r1, 0xBB, 0x3217
    ldxb r1, [r7+136]
    EXPECT_EQ r1, 0, 0x3218
    ja me_verify_far_pad

; --- sub 2: sol_memset_ spanning orig_dlen ([124..140] = 0xA5) ---
me_s2_memset:
    stb [r7+123], 0x33
    mov64 r1, r7
    add64 r1, 124
    mov64 r2, 0xA5
    mov64 r3, 16
    syscall sol_memset_

    ldxb r1, [r7+123]
    EXPECT_EQ r1, 0x33, 0x3219
    ldxb r1, [r7+124]
    EXPECT_EQ r1, 0xA5, 0x321A
    ldxb r1, [r7+128]
    EXPECT_EQ r1, 0xA5, 0x321B
    ldxb r1, [r7+139]
    EXPECT_EQ r1, 0xA5, 0x321C
    ldxb r1, [r7+140]
    EXPECT_EQ r1, 0, 0x321D
    ja me_verify_far_pad

; --- sub 3: sol_memcmp_ (4B i32 out ptr at align-4 unexpanded data+128) ---
me_s3_memcmp:
    stb [r7+0], 0x10
    stb [r7+16], 0x20
    ; Compare data[0..16] vs data[16..32] -> non-zero negative i32 written to data+128
    mov64 r1, r7
    mov64 r2, r7
    add64 r2, 16
    mov64 r3, 16
    mov64 r4, r7
    add64 r4, 128                   ; out_vaddr in unexpanded realloc padding
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x321E
    ldxw r1, [r7+128]
    jne r1, 0, me_s3_nz_ok
    RET_ERR 0x321F
me_s3_nz_ok:
    ; Also compare equal slices -> 0 written to data+128
    mov64 r1, r7
    mov64 r2, r7
    mov64 r3, 16
    mov64 r4, r7
    add64 r4, 128
    syscall sol_memcmp_
    ldxw r1, [r7+128]
    EXPECT_EQ r1, 0, 0x3220
    ja me_verify_far_pad

; --- sub 4: sol_sha256 (same-account src=data[0..3]="abc" -> dst=data[128..160]) ---
me_s4_sha256:
    ; Write "abc" into data[0..3]
    stb [r7+0], 0x61
    stb [r7+1], 0x62
    stb [r7+2], 0x63
    ; Slice descriptor on heap: {ptr = data, len = 3}
    stxdw [r8+0], r7
    stdw  [r8+8], 3
    mov64 r1, r8
    mov64 r2, 1
    mov64 r3, r7
    add64 r3, 128                   ; result in unexpanded realloc padding
    syscall sol_sha256
    EXPECT_EQ r0, 0, 0x3221
    ; SHA-256("abc") starts with ba 78 16 bf 8f 01 cf ea
    ldxdw r1, [r7+128]
    EXPECT_EQ r1, 0xeacf018fbf1678ba, 0x3222
    ja me_verify_far_pad

; --- sub 5: sol_keccak256 (same-account src=data[0..3]="abc" -> dst=data[128..160]) ---
me_s5_keccak256:
    stb [r7+0], 0x61
    stb [r7+1], 0x62
    stb [r7+2], 0x63
    stxdw [r8+0], r7
    stdw  [r8+8], 3
    mov64 r1, r8
    mov64 r2, 1
    mov64 r3, r7
    add64 r3, 128
    syscall sol_keccak256
    EXPECT_EQ r0, 0, 0x3223
    ; Keccak-256("abc") starts with 4e 03 65 7a ea 45 a9 4f
    ldxdw r1, [r7+128]
    EXPECT_EQ r1, 0x4fa945ea7a65034e, 0x3224
    ja me_verify_far_pad

; --- sub 6: sol_poseidon (Bn254X5 BE, same-account src=data[0..32] -> dst=data[128..160]) ---
me_s6_poseidon:
    mov64 r1, r7
    mov64 r2, 0
    mov64 r3, 32
    syscall sol_memset_
    stb [r7+31], 1                  ; field element = 1 (BE)
    stxdw [r8+0], r7
    stdw  [r8+8], 32
    mov64 r1, 0                     ; params = Bn254X5
    mov64 r2, 0                     ; endianness = BigEndian
    mov64 r3, r8                    ; vals_addr
    mov64 r4, 1                     ; vals_len
    mov64 r5, r7
    add64 r5, 128                   ; result in unexpanded realloc padding
    syscall sol_poseidon
    EXPECT_EQ r0, 0, 0x3225
    ; Verify non-zero hash written
    ldxdw r1, [r7+128]
    jne r1, 0, me_s6_ok
    RET_ERR 0x3226
me_s6_ok:
    ja me_verify_far_pad

; --- sub 7: sol_create_program_address (same-account seeds -> out=data[128..160]) ---
me_s7_create_pda:
    ; Put "mpad" in data[0..4]
    mov64 r1, r7
    lddw  r2, ro_me_seed
    mov64 r3, 4
    syscall sol_memcpy_
    ; First find valid bump into heap scratch (does NOT touch data[128..])
    stxdw [r8+0], r7
    stdw  [r8+8], 4
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r8
    add64 r4, 64                    ; heap expected pda
    mov64 r5, r8
    add64 r5, 96                    ; heap bump
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x3227
    ; Copy bump into data[4]
    ldxb  r1, [r8+96]
    stxb  [r7+4], r1
    ; Build 2-seed array on heap pointing into data[0..4] and data[4..5]
    stxdw [r8+0], r7
    stdw  [r8+8], 4
    mov64 r1, r7
    add64 r1, 4
    stxdw [r8+16], r1
    stdw  [r8+24], 1
    ; Call sol_create_program_address with out = data+128 (unexpanded realloc padding!)
    mov64 r1, r8
    mov64 r2, 2
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r7
    add64 r4, 128
    syscall sol_create_program_address
    EXPECT_EQ r0, 0, 0x3228
    ; Compare against heap expected pda
    mov64 r1, r7
    add64 r1, 128
    mov64 r2, r8
    add64 r2, 64
    mov64 r3, 32
    mov64 r4, r8
    add64 r4, 104
    syscall sol_memcmp_
    ldxw  r1, [r8+104]
    EXPECT_EQ r1, 0, 0x3229
    ja me_verify_far_pad

; --- sub 8: sol_try_find_program_address (2-output FD_VM_TRANSLATE_MUT split:
;            pda_out=data[16..48] in existing data, bump_out=data[128] in unexpanded pad!) ---
me_s8_find_pda:
    mov64 r1, r7
    lddw  r2, ro_me_seed
    mov64 r3, 4
    syscall sol_memcpy_
    stxdw [r8+0], r7
    stdw  [r8+8], 4
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r7
    add64 r4, 16                    ; output #1 in existing data
    mov64 r5, r7
    add64 r5, 128                   ; output #2 in unexpanded realloc padding!
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x322A
    ; Verify PDA non-zero and cross-check via sol_create_program_address into heap
    ldxdw r1, [r7+16]
    jne r1, 0, me_s8_nz
    RET_ERR 0x322B
me_s8_nz:
    mov64 r1, r7
    add64 r1, 128
    stxdw [r8+16], r1
    stdw  [r8+24], 1
    mov64 r1, r8
    mov64 r2, 2
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r8
    add64 r4, 64
    syscall sol_create_program_address
    EXPECT_EQ r0, 0, 0x322C
    mov64 r1, r7
    add64 r1, 16
    mov64 r2, r8
    add64 r2, 64
    mov64 r3, 32
    mov64 r4, r8
    add64 r4, 104
    syscall sol_memcmp_
    ldxw  r1, [r8+104]
    EXPECT_EQ r1, 0, 0x322D
    ja me_verify_far_pad

; --- sub 9: sol_get_return_data (2-output FD_VM_TRANSLATE_MUT split:
;            dst=data[16..32] in existing data, pid=data[128..160] in unexpanded pad!) ---
me_s9_retdata:
    mov64 r1, r7
    mov64 r2, 0x6C
    mov64 r3, 16
    syscall sol_memset_
    stb [r7+0], 0xFE
    stb [r7+15], 0xED
    mov64 r1, r7
    mov64 r2, 16
    syscall sol_set_return_data

    mov64 r1, r7
    add64 r1, 16                    ; output #1 in existing data
    mov64 r2, 16
    mov64 r3, r7
    add64 r3, 128                   ; output #2 (program_id) in unexpanded realloc padding!
    syscall sol_get_return_data
    EXPECT_EQ r0, 16, 0x322E
    ldxb r1, [r7+16]
    EXPECT_EQ r1, 0xFE, 0x322F
    ldxb r1, [r7+31]
    EXPECT_EQ r1, 0xED, 0x3230
    ; Verify program_id at data+128 matches self program_id
    mov64 r1, r7
    add64 r1, 128
    lddw  r2, MM_HEAP + H_PROG_ID
    ldxdw r2, [r2+0]
    mov64 r3, 32
    mov64 r4, r8
    syscall sol_memcmp_
    ldxw  r1, [r8+0]
    EXPECT_EQ r1, 0, 0x3231
    ja me_verify_far_pad

; --- sub 10: sol_secp256k1_recover (same-account msg+sig -> 64B pub in unexpanded pad) ---
me_s10_secp256k1:
    ; Copy msg (32B) to data[0..32] and sig (64B) to data[32..96]
    mov64 r1, r7
    lddw  r2, ro_me_secp_msg
    mov64 r3, 32
    syscall sol_memcpy_
    mov64 r1, r7
    add64 r1, 32
    lddw  r2, ro_me_secp_sig
    mov64 r3, 64
    syscall sol_memcpy_

    mov64 r1, r7                    ; hash_addr = data[0..32]
    mov64 r2, 1                     ; recovery_id = 1
    mov64 r3, r7
    add64 r3, 32                    ; sig_addr = data[32..96]
    mov64 r4, r7
    add64 r4, 128                   ; result_addr = unexpanded realloc padding (64B)
    syscall sol_secp256k1_recover
    EXPECT_EQ r0, 0, 0x3232

    ; Verify recovered 64B pubkey matches ro_me_secp_pub
    mov64 r1, r7
    add64 r1, 128
    lddw  r2, ro_me_secp_pub
    mov64 r3, 64
    mov64 r4, r8
    syscall sol_memcmp_
    ldxw  r1, [r8+0]
    EXPECT_EQ r1, 0, 0x3233
    ja me_verify_far_pad

; --- sub 11: sol_big_mod_exp (SIMD-0529 LE, same-account base/exp/mod -> unexpanded pad) ---
me_s11_big_mod_exp:
    ; 2^10 mod 1001 = 1024 mod 1001 = 23 = 0x0017 (little-endian: [0x17, 0x00], odd modulus > 1)
    stb [r7+0], 2                   ; base = [0x02] (len 1)
    stb [r7+1], 10                  ; exp  = [0x0A] (len 1)
    stb [r7+2], 0xE9                ; mod  = [0xE9, 0x03] = 1001 LE (len 2)
    stb [r7+3], 0x03

    ; SolBigModExpParams on heap (48B, 8-byte aligned)
    stxdw [r8+0], r7                ; base ptr
    stdw  [r8+8], 1                 ; base_len
    mov64 r1, r7
    add64 r1, 1
    stxdw [r8+16], r1               ; exp ptr
    stdw  [r8+24], 1                ; exp_len
    mov64 r1, r7
    add64 r1, 2
    stxdw [r8+32], r1               ; mod ptr
    stdw  [r8+40], 2                ; mod_len

    mov64 r1, r8                    ; params_vaddr
    mov64 r2, r7
    add64 r2, 128                   ; result_vaddr (2B in unexpanded realloc padding)
    syscall sol_big_mod_exp
    EXPECT_EQ r0, 0, 0x3234
    ldxb  r1, [r7+128]
    EXPECT_EQ r1, 0x17, 0x3235
    ldxb  r1, [r7+129]
    EXPECT_EQ r1, 0x00, 0x3236
    ja me_verify_far_pad

; --- sub 12: sol_curve_group_op (Ed25519 ADD of identity+identity -> unexpanded pad) ---
me_s12_curve_op:
    mov64 r1, r7
    mov64 r2, 0
    mov64 r3, 64
    syscall sol_memset_
    stb [r7+0], 1                   ; Ed25519 identity point: [1, 0, ..., 0]
    stb [r7+32], 1

    mov64 r1, 0                     ; CURVE25519_EDWARDS
    mov64 r2, 0                     ; ADD
    mov64 r3, r7                    ; left = data[0..32]
    mov64 r4, r7
    add64 r4, 32                    ; right = data[32..64]
    mov64 r5, r7
    add64 r5, 128                   ; result = unexpanded realloc padding (32B)
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x3237
    ldxb  r1, [r7+128]
    EXPECT_EQ r1, 1, 0x3238
    ldxb  r1, [r7+159]
    EXPECT_EQ r1, 0, 0x3239
    ja me_verify_far_pad

; --- sub 13: sol_curve_multiscalar_mul (Ed25519 MSM len=1 -> unexpanded pad) ---
me_s13_curve_msm:
    mov64 r1, r7
    mov64 r2, 0
    mov64 r3, 64
    syscall sol_memset_
    stb [r7+0], 1                   ; scalar = 1 (LE)
    stb [r7+32], 1                  ; point = Ed25519 identity

    mov64 r1, 0                     ; CURVE25519_EDWARDS
    mov64 r2, r7                    ; scalars = data[0..32]
    mov64 r3, r7
    add64 r3, 32                    ; points = data[32..64]
    mov64 r4, 1                     ; len = 1
    mov64 r5, r7
    add64 r5, 128                   ; result = unexpanded realloc padding (32B)
    syscall sol_curve_multiscalar_mul
    EXPECT_EQ r0, 0, 0x323A
    ldxb  r1, [r7+128]
    EXPECT_EQ r1, 1, 0x323B
    ja me_verify_far_pad

; --- sub 14: sol_curve_decompress (BLS12-381 G1 BE identity -> 96B unexpanded pad) ---
me_s14_curve_decomp:
    mov64 r1, r7
    mov64 r2, 0
    mov64 r3, 48
    syscall sol_memset_
    stb [r7+0], 0xC0                ; compressed BE G1 infinity

    mov64 r1, 0x85                  ; BLS12_381_G1_BE (5 | 0x80)
    mov64 r2, r7                    ; compressed 48B in data[0..48]
    mov64 r3, r7
    add64 r3, 128                   ; uncompressed 96B in unexpanded realloc padding
    syscall sol_curve_decompress
    EXPECT_EQ r0, 0, 0x323C
    ldxb  r1, [r7+128]
    EXPECT_EQ r1, 0x40, 0x323D
    ldxb  r1, [r7+223]
    EXPECT_EQ r1, 0, 0x323E
    ja me_verify_far_pad

; --- sub 15: sol_curve_pairing_map (BLS12-381 BE 1 pair inf -> 576B unexpanded pad) ---
me_s15_curve_pair:
    ; G1 uncompressed BE infinity in data[0..96]
    mov64 r1, r7
    mov64 r2, 0
    mov64 r3, 96
    syscall sol_memset_
    stb [r7+0], 0x40
    ; G2 uncompressed BE infinity on heap[0..192]
    mov64 r1, r8
    mov64 r2, 0
    mov64 r3, 192
    syscall sol_memset_
    stb [r8+0], 0x40

    mov64 r1, 0x84                  ; BLS12_381_BE (4 | 0x80)
    mov64 r2, 1                     ; num_pairs = 1
    mov64 r3, r7                    ; g1_points = data[0..96]
    mov64 r4, r8                    ; g2_points = heap[0..192]
    mov64 r5, r7
    add64 r5, 128                   ; result = 576B GT element in unexpanded pad!
    syscall sol_curve_pairing_map
    EXPECT_EQ r0, 0, 0x323F
    ; GT identity in BE ends with 0x01 at byte 575 (data+128+575 = data+703)
    ldxb  r1, [r7+703]
    EXPECT_EQ r1, 1, 0x3240
    ja me_verify_far_pad

; --- sub 16: sol_alt_bn128_group_op (BN128 G1 ADD BE of 0+0 -> 64B unexpanded pad) ---
me_s16_bn128_op:
    mov64 r1, r7
    mov64 r2, 0
    mov64 r3, 128
    syscall sol_memset_

    mov64 r1, 0                     ; G1_ADD_BE
    mov64 r2, r7                    ; 128B input in data[0..128]
    mov64 r3, 128
    mov64 r4, r7
    add64 r4, 128                   ; 64B result in unexpanded realloc padding
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 0, 0x3241
    ldxdw r1, [r7+128]
    EXPECT_EQ r1, 0, 0x3242
    ja me_verify_far_pad

; --- sub 17: sol_alt_bn128_compression (BN128 G1 COMPRESS BE -> 32B unexpanded pad) ---
me_s17_bn128_comp:
    mov64 r1, r7
    mov64 r2, 0
    mov64 r3, 64
    syscall sol_memset_

    mov64 r1, 0                     ; G1_COMPRESS_BE
    mov64 r2, r7                    ; 64B input in data[0..64]
    mov64 r3, 64
    mov64 r4, r7
    add64 r4, 128                   ; 32B result in unexpanded realloc padding
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x3243
    ldxdw r1, [r7+128]
    EXPECT_EQ r1, 0, 0x3244
    ja me_verify_far_pad

; --- sub 18: sol_get_processed_sibling_instruction (4-output FD_VM_TRANSLATE_MUT:
;             meta in existing data[0..16], pid/data/accounts in unexpanded pad!) ---
; Expects ix #0 to be CMD_NOOP ([0x00], 0 accounts) targeting this program.
me_s18_sibling:
    ; Pre-populate meta at data[0..16]: {data_len=1, accounts_len=0}
    stdw [r7+0], 1
    stdw [r7+8], 0

    mov64 r1, 0                     ; index = 0 (immediately preceding sibling)
    mov64 r2, r7                    ; meta_out = data[0..16] (existing data)
    mov64 r3, r7
    add64 r3, 128                   ; pid_out = data[128..160] (unexpanded pad!)
    mov64 r4, r7
    add64 r4, 160                   ; data_out = data[160..161]
    mov64 r5, r7
    add64 r5, 168                   ; accounts_out (len 0)
    syscall sol_get_processed_sibling_instruction
    EXPECT_EQ r0, 1, 0x3245
    ; Verify sibling data[0] == CMD_NOOP (0) and program_id == self
    ldxb  r1, [r7+160]
    EXPECT_EQ r1, 0, 0x3246
    mov64 r1, r7
    add64 r1, 128
    lddw  r2, MM_HEAP + H_PROG_ID
    ldxdw r2, [r2+0]
    mov64 r3, 32
    mov64 r4, r8
    syscall sol_memcmp_
    ldxw  r1, [r8+0]
    EXPECT_EQ r1, 0, 0x3247
    ja me_verify_far_pad

; --- sub 19: sol_memset_ exact last byte of 10 KiB realloc padding (data+128+10239) ---
me_s19_last_byte:
    mov64 r1, r7
    add64 r1, 10367                 ; 128 + 10239 = exact last byte of 10 KiB padding
    mov64 r2, 0x77
    mov64 r3, 1
    syscall sol_memset_

    ; First byte and middle of padding must now be readable & zero-filled!
    ldxb  r1, [r7+128]
    EXPECT_EQ r1, 0, 0x3248
    ldxb  r1, [r7+4224]             ; 128 + 4096
    EXPECT_EQ r1, 0, 0x3249
    ldxb  r1, [r7+10367]
    EXPECT_EQ r1, 0x77, 0x324A
    ja me_check_bump_len

; --- sub 20: sol_sha512 (feature-gated, same-account src=data[0..3]="abc" -> 64B dst=data[128..192]) ---
me_s20_sha512:
    stb [r7+0], 0x61
    stb [r7+1], 0x62
    stb [r7+2], 0x63
    stxdw [r8+0], r7
    stdw  [r8+8], 3
    mov64 r1, r8
    mov64 r2, 1
    mov64 r3, r7
    add64 r3, 128                   ; 64B SHA-512 result in unexpanded realloc padding
    syscall sol_sha512
    EXPECT_EQ r0, 0, 0x324B
    ; SHA-512("abc") starts with dd af 35 a1 93 61 7a ba
    ldxdw r1, [r7+128]
    EXPECT_EQ r1, 0xba7a6193a135afdd, 0x324C
    ja me_verify_far_pad

; --- sub 21: sol_curve_decompress(SECP256R1_BE) same-account -> 64B in unexpanded pad ---
me_s21_p256_decomp:
    mov64 r1, r7
    lddw  r2, ro_p256_g_comp_be
    mov64 r3, 33
    syscall sol_memcpy_
    mov64 r1, 0x87                  ; SECP256R1_BE
    mov64 r2, r7                    ; compressed 33B in data[0..33]
    mov64 r3, r7
    add64 r3, 128                   ; 64B uncompressed G in unexpanded realloc padding!
    syscall sol_curve_decompress
    EXPECT_EQ r0, 0, 0x324D
    mov64 r1, r7
    add64 r1, 128
    lddw  r2, ro_p256_g_be
    mov64 r3, 64
    mov64 r4, r8
    syscall sol_memcmp_
    ldxw  r1, [r8+0]
    EXPECT_EQ r1, 0, 0x324E
    ja me_verify_far_pad

; --- Common far-padding verification (proves syscall expanded the full 10 KiB pad!) ---
me_verify_far_pad:
    ldxb  r1, [r7+4224]             ; data[128 + 4096]
    EXPECT_EQ r1, 0, 0x3250
    ldxb  r1, [r7+10367]            ; data[128 + 10239] (last byte of 10 KiB pad)
    EXPECT_EQ r1, 0, 0x3251

me_check_bump_len:
    ; Optional instr_data[2] == 1 -> bump acct[0].data_len to 192 (128+64)
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jlt   r2, 3, me_done
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r3, [r1+2]
    jeq   r3, 0, me_done
    stdw  [r6+ACC_DATA_LEN], 192

me_done:
    mov64 r0, 0
    FRAME_POP 64
    exit

; ============================================================================
; CMD_SYSCALL_REALLOC_FAULT (0x33)
; ============================================================================
cmd_syscall_realloc_fault:
    FRAME_PUSH 64

    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jge   r2, 2, mef_has_sub
    RET_ERR 0x3301
mef_has_sub:
    LOAD_ACCT_PTR r6, 0
    mov64 r7, r6
    add64 r7, ACC_DATA              ; r7 = acct[0].data (orig_dlen == 128)
    lddw  r8, MM_HEAP + H_SCRATCH

    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r3, [r1+1]

    jeq r3, 0,  mef_0_vm_load_pad
    jeq r3, 1,  mef_1_memcmp_read_pad
    jeq r3, 2,  mef_2_retdata_read_pad
    jeq r3, 3,  mef_3_zero_memset_no_expand
    jeq r3, 4,  mef_4_zero_memcpy_no_expand
    jeq r3, 5,  mef_5_past_10k
    jeq r3, 6,  mef_6_span_10k
    jeq r3, 7,  mef_7_ro_data_write
    jeq r3, 8,  mef_8_ro_pad_write
    jeq r3, 9,  mef_9_clock_in_input
    jeq r3, 10, mef_10_get_sysvar_in_input
    jeq r3, 11, mef_11_clock_unaligned
    jeq r3, 12, mef_12_memcmp_unaligned_pad
    jeq r3, 13, mef_13_pda_overlap_boundary
    jeq r3, 14, mef_14_memcpy_overlap_boundary
    jeq r3, 15, mef_15_sibling_overlap_pad
    jeq r3, 16, mef_16_cpi_infos_in_input
    jeq r3, 17, mef_17_last_restart_in_input
    jeq r3, 18, mef_18_epoch_rewards_in_input
    jeq r3, 19, mef_19_epoch_rewards_align8
    RET_ERR 0x33FF

; sub 0: Direct VM load from unexpanded realloc padding -> AccessViolation
mef_0_vm_load_pad:
    ldxb r0, [r7+128]
    RET_ERR 0x3310

; sub 1: sol_memcmp_ READ from unexpanded realloc padding -> AccessViolation
mef_1_memcmp_read_pad:
    mov64 r1, r7
    add64 r1, 128
    mov64 r2, r7
    mov64 r3, 1
    mov64 r4, r8
    syscall sol_memcmp_
    RET_ERR 0x3311

; sub 2: sol_set_return_data READ from unexpanded realloc padding -> AccessViolation
mef_2_retdata_read_pad:
    mov64 r1, r7
    add64 r1, 128
    mov64 r2, 4
    syscall sol_set_return_data
    RET_ERR 0x3312

; sub 3: sol_memset_(pad, 0xAA, 0) succeeds WITHOUT expanding -> next ldxb faults!
mef_3_zero_memset_no_expand:
    mov64 r1, r7
    add64 r1, 128
    mov64 r2, 0xAA
    mov64 r3, 0
    syscall sol_memset_
    ldxb r0, [r7+128]               ; must STILL fault with AccessViolation!
    RET_ERR 0x3313

; sub 4: sol_memcpy_(pad, data, 0) succeeds WITHOUT expanding -> next ldxb faults!
mef_4_zero_memcpy_no_expand:
    mov64 r1, r7
    add64 r1, 128
    mov64 r2, r7
    mov64 r3, 0
    syscall sol_memcpy_
    ldxb r0, [r7+128]               ; must STILL fault with AccessViolation!
    RET_ERR 0x3314

; sub 5: sol_memset_ spanning fragmented metadata -> account-data region boundary -> AccessViolation
mef_5_past_10k:
    mov64 r1, r7
    add64 r1, -1                    ; last byte of data_len (metadata region) + first byte of data (account region)
    mov64 r2, 0x11
    mov64 r3, 2
    syscall sol_memset_
    RET_ERR 0x3315

; sub 6: sol_memset_ spanning end of 10 KiB realloc padding -> AccessViolation
mef_6_span_10k:
    mov64 r1, r7
    add64 r1, 10367                 ; 128 + 10239 (len 2 crosses into next region)
    mov64 r2, 0x11
    mov64 r3, 2
    syscall sol_memset_
    RET_ERR 0x3316

; sub 7: sol_memset_ to read-only acct existing data -> AccessViolation
mef_7_ro_data_write:
    mov64 r1, r7
    mov64 r2, 0x22
    mov64 r3, 1
    syscall sol_memset_
    RET_ERR 0x3317

; sub 8: sol_memset_ to read-only acct realloc padding -> AccessViolation
mef_8_ro_pad_write:
    mov64 r1, r7
    add64 r1, 128
    mov64 r2, 0x22
    mov64 r3, 1
    syscall sol_memset_
    RET_ERR 0x3318

; sub 9: sol_get_clock_sysvar targeting input/realloc region -> InvalidPointer
mef_9_clock_in_input:
    mov64 r1, r7
    add64 r1, 128
    syscall sol_get_clock_sysvar
    RET_ERR 0x3319

; sub 10: sol_get_sysvar targeting input/realloc region -> InvalidPointer
mef_10_get_sysvar_in_input:
    lddw  r1, ro_me_clock_id
    mov64 r2, r7
    add64 r2, 128
    mov64 r3, 0
    mov64 r4, 8
    syscall sol_get_sysvar
    RET_ERR 0x331A

; sub 11: sol_get_clock_sysvar with unaligned heap pointer -> UnalignedPointer
mef_11_clock_unaligned:
    mov64 r1, r8
    add64 r1, 1                     ; align % 8 == 1
    syscall sol_get_clock_sysvar
    RET_ERR 0x331B

; sub 12: sol_memcmp_ with unaligned 4B i32 out in unexpanded padding -> UnalignedPointer
mef_12_memcmp_unaligned_pad:
    mov64 r1, r7
    mov64 r2, r7
    mov64 r3, 4
    mov64 r4, r7
    add64 r4, 129                   ; align % 4 == 1 in unexpanded realloc padding
    syscall sol_memcmp_
    RET_ERR 0x331C

; sub 13: sol_try_find_program_address overlapping outputs across orig_dlen -> CopyOverlapping
mef_13_pda_overlap_boundary:
    lddw  r1, ro_me_seed
    stxdw [r8+0], r1
    stdw  [r8+8], 4
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r7
    add64 r4, 104                   ; pda_out = [104..136] (crosses orig_dlen=128)
    mov64 r5, r7
    add64 r5, 128                   ; bump_out = [128..129] (overlaps pda_out!)
    syscall sol_try_find_program_address
    RET_ERR 0x331D

; sub 14: sol_memcpy_ overlapping src in data & dst crossing into pad -> CopyOverlapping
mef_14_memcpy_overlap_boundary:
    mov64 r1, r7
    add64 r1, 120                   ; dst = [120..136]
    mov64 r2, r7
    add64 r2, 112                   ; src = [112..128] (overlaps [120..128])
    mov64 r3, 16
    syscall sol_memcpy_
    RET_ERR 0x331E

; sub 15: sol_get_processed_sibling_instruction overlapping pid & data_out in pad -> CopyOverlapping
mef_15_sibling_overlap_pad:
    stdw [r7+0], 1                  ; meta.data_len = 1 (matches sibling CMD_NOOP)
    stdw [r7+8], 0                  ; meta.accounts_len = 0
    mov64 r1, 0
    mov64 r2, r7                    ; meta = data[0..16]
    mov64 r3, r7
    add64 r3, 128                   ; pid_out = [128..160]
    mov64 r4, r7
    add64 r4, 144                   ; data_out = [144..145] (overlaps pid_out!)
    mov64 r5, r7
    add64 r5, 168
    syscall sol_get_processed_sibling_instruction
    RET_ERR 0x331F

; sub 16: sol_invoke_signed_c with account_infos ptr in input/realloc region -> InvalidPointer
mef_16_cpi_infos_in_input:
    ; Build minimal SolInstruction on heap[0..40]: {pid, accounts=0, acct_len=0, data=heap+64, data_len=1}
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0], r1                ; program_id
    stdw  [r8+8], 0                 ; accounts
    stdw  [r8+16], 0                ; account_len
    mov64 r1, r8
    add64 r1, 64
    stb   [r8+64], 0                ; CMD_NOOP
    stxdw [r8+24], r1               ; data
    stdw  [r8+32], 1                ; data_len

    mov64 r1, r8                    ; instruction_addr
    mov64 r2, r7
    add64 r2, 128                   ; account_infos_addr in input/realloc region!
    mov64 r3, 1                     ; account_infos_len = 1
    mov64 r4, 0                     ; signers_seeds
    mov64 r5, 0                     ; signers_seeds_len
    syscall sol_invoke_signed_c
    RET_ERR 0x3320

; sub 17: sol_get_last_restart_slot targeting input/realloc region -> InvalidPointer
mef_17_last_restart_in_input:
    mov64 r1, r7
    add64 r1, 128
    syscall sol_get_last_restart_slot
    RET_ERR 0x3321

; sub 18: sol_get_epoch_rewards_sysvar targeting input/realloc region -> InvalidPointer
mef_18_epoch_rewards_in_input:
    mov64 r1, r7
    add64 r1, 128
    syscall sol_get_epoch_rewards_sysvar
    RET_ERR 0x3322

; sub 19: sol_get_epoch_rewards_sysvar with 8B-aligned (NOT 16B-aligned) heap ptr -> UnalignedPointer
mef_19_epoch_rewards_align8:
    mov64 r1, r8
    add64 r1, 8
    syscall sol_get_epoch_rewards_sysvar
    RET_ERR 0x3323
