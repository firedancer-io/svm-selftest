; ============================================================================
; runtime_syscalls.s — Core syscall suite + V3 sol_multi3 (SIMD-0645)
; Error codes: 0x2201..0x22FF
;
; Covers:
;   - sol_log_, sol_log_64_, sol_log_compute_units_, sol_log_pubkey, sol_log_data
;   - sol_memcpy_, sol_memmove_ (overlapping fwd & bwd), sol_memcmp_ (<,==,>),
;     sol_memset_
;   - sol_sha256 (multi-slice "a"+"bc" -> ba7816bf8f01cfea...)
;   - sol_keccak256 (multi-slice "a"+"bc" -> 4e03657aea45a94f...)
;   - sol_get_clock_sysvar, sol_get_rent_sysvar, sol_get_epoch_schedule_sysvar
;   - sol_get_stack_height, sol_set_return_data, sol_get_return_data
;   - V3 ONLY (CMD_SYSCALL_MULTI3): sol_multi3 128-bit wrapping multiply
; ============================================================================

.rodata
.align 8
ro_log_msg:
    .ascii "selftest-syscalls"
.equ RO_LOG_MSG_LEN, 17

ro_hash_part1:
    .ascii "a"
ro_hash_part2:
    .ascii "bc"

; Expected SHA-256("abc"):
; ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
.align 8
ro_sha256_abc:
    .byte 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea
    .byte 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23
    .byte 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c
    .byte 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad

; Expected Keccak-256("abc"):
; 4e03657a ea45a94f c7d47ba8 26c8d667 c0d1e6e3 3a64a036 ec44f58f a12d6c45
.align 8
ro_keccak256_abc:
    .byte 0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f
    .byte 0xc7, 0xd4, 0x7b, 0xa8, 0x26, 0xc8, 0xd6, 0x67
    .byte 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64, 0xa0, 0x36
    .byte 0xec, 0x44, 0xf5, 0x8f, 0xa1, 0x2d, 0x6c, 0x45

.align 8
ro_sha512_abc:
    ; Expected SHA-512("abc") (64B)
    .byte 0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba
    .byte 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31
    .byte 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2
    .byte 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a
    .byte 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8
    .byte 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd
    .byte 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e
    .byte 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f

.align 8
ro_mem_src:
    .byte 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80

; NIST P-256 (secp256r1) generator G (BE, 64B: Gx || Gy) and compressed G (BE, 33B: 0x03 || Gx)
.align 8
ro_p256_g_be:
    .byte 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47
    .byte 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2
    .byte 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0
    .byte 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96
    .byte 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b
    .byte 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16
    .byte 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce
    .byte 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5

; P-256 generator G in little-endian (Gx_le || Gy_le)
.align 8
ro_p256_g_le:
    .byte 0x96, 0xc2, 0x98, 0xd8, 0x45, 0x39, 0xa1, 0xf4
    .byte 0xa0, 0x33, 0xeb, 0x2d, 0x81, 0x7d, 0x03, 0x77
    .byte 0xf2, 0x40, 0xa4, 0x63, 0xe5, 0xe6, 0xbc, 0xf8
    .byte 0x47, 0x42, 0x2c, 0xe1, 0xf2, 0xd1, 0x17, 0x6b
    .byte 0xf5, 0x51, 0xbf, 0x37, 0x68, 0x40, 0xb6, 0xcb
    .byte 0xce, 0x5e, 0x31, 0x6b, 0x57, 0x33, 0xce, 0x2b
    .byte 0x16, 0x9e, 0x0f, 0x7c, 0x4a, 0xeb, 0xe7, 0x8e
    .byte 0x9b, 0x7f, 0x1a, 0xfe, 0xe2, 0x42, 0xe3, 0x4f

.align 8
ro_p256_g_comp_be:
    .byte 0x03
    .byte 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47
    .byte 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2
    .byte 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0
    .byte 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96

.text

; ----------------------------------------------------------------------------
; CMD_SYSCALLS (0x30)
; ----------------------------------------------------------------------------
cmd_syscalls:
    lddw r6, MM_HEAP + H_SCRATCH    ; scratch base

    ; --- 1. Logging syscalls ---
    lddw r1, ro_log_msg
    mov64 r2, RO_LOG_MSG_LEN
    syscall sol_log_
    EXPECT_EQ r0, 0, 0x2201

    mov64 r1, 1
    mov64 r2, 2
    mov64 r3, 3
    mov64 r4, 4
    mov64 r5, SBPF_VERSION
    syscall sol_log_64_
    EXPECT_EQ r0, 0, 0x2202

    syscall sol_log_compute_units_
    EXPECT_EQ r0, 0, 0x2203

    lddw r7, MM_HEAP
    ldxdw r1, [r7+H_PROG_ID]
    syscall sol_log_pubkey
    EXPECT_EQ r0, 0, 0x2204

    ; sol_log_data: 1 slice pointing to ro_log_msg
    lddw r1, ro_log_msg
    stxdw [r6+0], r1
    stdw [r6+8], RO_LOG_MSG_LEN
    mov64 r1, r6
    mov64 r2, 1
    syscall sol_log_data
    EXPECT_EQ r0, 0, 0x2205

    ; --- 2. sol_memset_ / sol_memcpy_ / sol_memmove_ / sol_memcmp_ ---
    ; memset 16 bytes @ r6+0x100 with 0xAA
    mov64 r1, r6
    add64 r1, 0x100
    mov64 r2, 0xAA
    mov64 r3, 16
    syscall sol_memset_
    EXPECT_EQ r0, 0, 0x2206
    ldxdw r1, [r6+0x100]
    EXPECT_EQ r1, 0xAAAAAAAAAAAAAAAA, 0x2207

    ; memcpy 8 bytes from ro_mem_src -> r6+0x100
    mov64 r1, r6
    add64 r1, 0x100
    lddw r2, ro_mem_src
    mov64 r3, 8
    syscall sol_memcpy_
    EXPECT_EQ r0, 0, 0x2208
    ldxdw r1, [r6+0x100]
    EXPECT_EQ r1, 0x8070605040302010, 0x2209

    ; Overlapping memmove FORWARD: dst = r6+0x102, src = r6+0x100, len = 6
    ; Before: [10 20 30 40 50 60 70 80]
    ; After:  [10 20 10 20 30 40 50 60]
    mov64 r1, r6
    add64 r1, 0x102
    mov64 r2, r6
    add64 r2, 0x100
    mov64 r3, 6
    syscall sol_memmove_
    EXPECT_EQ r0, 0, 0x220A
    ldxdw r1, [r6+0x100]
    EXPECT_EQ r1, 0x6050403020102010, 0x220B

    ; Overlapping memmove BACKWARD: dst = r6+0x100, src = r6+0x102, len = 6
    ; After:  [10 20 30 40 50 60 50 60]
    mov64 r1, r6
    add64 r1, 0x100
    mov64 r2, r6
    add64 r2, 0x102
    mov64 r3, 6
    syscall sol_memmove_
    EXPECT_EQ r0, 0, 0x220C
    ldxdw r1, [r6+0x100]
    EXPECT_EQ r1, 0x6050605040302010, 0x220D

    ; memcmp: eq (0), lt (<0), gt (>0)
    ; Store 0x01020304 at r6+0x120 and 0x01020305 at r6+0x128
    stw [r6+0x120], 0x04030201      ; bytes 01 02 03 04
    stw [r6+0x128], 0x05030201      ; bytes 01 02 03 05

    mov64 r1, r6
    add64 r1, 0x120
    mov64 r2, r6
    add64 r2, 0x120
    mov64 r3, 4
    mov64 r4, r6
    add64 r4, 0x130
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x220E
    ldxw r1, [r6+0x130]
    EXPECT_EQ r1, 0, 0x220F

    mov64 r1, r6
    add64 r1, 0x120
    mov64 r2, r6
    add64 r2, 0x128
    mov64 r3, 4
    mov64 r4, r6
    add64 r4, 0x130
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x2210
    ldxw r1, [r6+0x130]             ; (int)4 - (int)5 == -1 (0xFFFFFFFF)
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x2211

    mov64 r1, r6
    add64 r1, 0x128
    mov64 r2, r6
    add64 r2, 0x120
    mov64 r3, 4
    mov64 r4, r6
    add64 r4, 0x130
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x2212
    ldxw r1, [r6+0x130]             ; +1
    EXPECT_EQ r1, 1, 0x2213

    ; --- 3. sol_sha256 multi-slice ("a" + "bc" == "abc") ---
    lddw r1, ro_hash_part1
    stxdw [r6+0x140], r1
    stdw [r6+0x148], 1
    lddw r1, ro_hash_part2
    stxdw [r6+0x150], r1
    stdw [r6+0x158], 2

    mov64 r1, r6
    add64 r1, 0x140
    mov64 r2, 2
    mov64 r3, r6
    add64 r3, 0x180
    syscall sol_sha256
    EXPECT_EQ r0, 0, 0x2214

    mov64 r1, r6
    add64 r1, 0x180
    lddw r2, ro_sha256_abc
    mov64 r3, 32
    mov64 r4, r6
    add64 r4, 0x130
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x2215
    ldxw r1, [r6+0x130]
    EXPECT_EQ r1, 0, 0x2216

    ; --- 4. sol_keccak256 multi-slice ("a" + "bc" == "abc") ---
    mov64 r1, r6
    add64 r1, 0x140
    mov64 r2, 2
    mov64 r3, r6
    add64 r3, 0x1A0
    syscall sol_keccak256
    EXPECT_EQ r0, 0, 0x2217

    mov64 r1, r6
    add64 r1, 0x1A0
    lddw r2, ro_keccak256_abc
    mov64 r3, 32
    mov64 r4, r6
    add64 r4, 0x130
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x2218
    ldxw r1, [r6+0x130]
    EXPECT_EQ r1, 0, 0x2219

    ; --- 4b. sol_sha512 (feature-gated enable_sha512_syscall) multi-slice ("a" + "bc") ---
    mov64 r1, r6
    add64 r1, 0x140
    mov64 r2, 2
    mov64 r3, r6
    add64 r3, 0x340                 ; 64B SHA-512 output
    syscall sol_sha512
    EXPECT_EQ r0, 0, 0x2222

    mov64 r1, r6
    add64 r1, 0x340
    lddw r2, ro_sha512_abc
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x130
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x2223
    ldxw r1, [r6+0x130]
    EXPECT_EQ r1, 0, 0x2224

    ; --- 5. Sysvars (clock, rent, epoch_schedule, last_restart_slot, epoch_rewards, get_sysvar, get_epoch_stake) ---
    mov64 r1, r6
    add64 r1, 0x200                 ; Clock (40B, 8-byte aligned)
    syscall sol_get_clock_sysvar
    EXPECT_EQ r0, 0, 0x221A

    mov64 r1, r6
    add64 r1, 0x240                 ; Rent (24B, 8-byte aligned)
    syscall sol_get_rent_sysvar
    EXPECT_EQ r0, 0, 0x221B
    ldxdw r1, [r6+0x240]            ; lamports_per_byte_year > 0
    jeq r1, 0, syscall_err_rent

    mov64 r1, r6
    add64 r1, 0x280                 ; EpochSchedule (40B, 8-byte aligned)
    syscall sol_get_epoch_schedule_sysvar
    EXPECT_EQ r0, 0, 0x221C
    ldxdw r1, [r6+0x280]            ; slots_per_epoch > 0
    jeq r1, 0, syscall_err_esched

    ; sol_get_last_restart_slot (8B, 8-byte aligned)
    mov64 r1, r6
    add64 r1, 0x380
    syscall sol_get_last_restart_slot
    EXPECT_EQ r0, 0, 0x2225

    ; sol_get_epoch_rewards_sysvar (96B, 16-byte aligned! r6+0x400 is 16B aligned)
    mov64 r1, r6
    add64 r1, 0x400
    syscall sol_get_epoch_rewards_sysvar
    EXPECT_EQ r0, 0, 0x2226
    ldxdw r1, [r6+0x400]            ; distribution_starting_block_height == 100
    EXPECT_EQ r1, 100, 0x2227
    ldxdw r1, [r6+0x408]            ; num_partitions == 4
    EXPECT_EQ r1, 4, 0x2228
    ldxdw r1, [r6+0x440]            ; total_rewards == 5000
    EXPECT_EQ r1, 5000, 0x2229
    ldxb  r1, [r6+0x450]            ; active == 1
    EXPECT_EQ r1, 1, 0x222A

    ; sol_get_sysvar positive read: full Clock (offset=0, sz=40) & slice (offset=16, sz=8 -> epoch)
    lddw  r1, ro_me_clock_id
    mov64 r2, r6
    add64 r2, 0x480
    mov64 r3, 0                     ; offset = 0
    mov64 r4, 40                    ; sz = 40
    syscall sol_get_sysvar
    EXPECT_EQ r0, 0, 0x222B
    ; Compare against sol_get_clock_sysvar result at r6+0x200
    mov64 r1, r6
    add64 r1, 0x480
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, 40
    mov64 r4, r6
    add64 r4, 0x130
    syscall sol_memcmp_
    ldxw  r1, [r6+0x130]
    EXPECT_EQ r1, 0, 0x222C

    ; sol_get_sysvar with offset=16, sz=8 -> Clock.epoch
    lddw  r1, ro_me_clock_id
    mov64 r2, r6
    add64 r2, 0x4C0
    mov64 r3, 16
    mov64 r4, 8
    syscall sol_get_sysvar
    EXPECT_EQ r0, 0, 0x222D
    ldxdw r1, [r6+0x4C0]
    ldxdw r2, [r6+0x210]            ; Clock.epoch from sol_get_clock_sysvar
    EXPECT_EQ_REG r1, r2, 0x222E

    ; sol_get_sysvar unknown sysvar id -> returns 2
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    mov64 r2, r6
    add64 r2, 0x4C0
    mov64 r3, 0
    mov64 r4, 8
    syscall sol_get_sysvar
    EXPECT_EQ r0, 2, 0x222F

    ; sol_get_epoch_stake: var_addr=0 returns total active stake; unknown vote pubkey returns 0
    mov64 r1, 0
    syscall sol_get_epoch_stake
    EXPECT_EQ r0, 1234567890, 0x2240
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    syscall sol_get_epoch_stake
    EXPECT_EQ r0, 0, 0x2241

    ; --- 7. sol_curve_validate_point (Ed25519, Ristretto255, BLS12-381 G1 & G2 BE) ---
    ; Zero 192B buffer at r6+0x500
    mov64 r1, r6
    add64 r1, 0x500
    mov64 r2, 0
    mov64 r3, 192
    syscall sol_memset_

    ; Ed25519 (curve=0): identity [1, 0..0] -> 0 (valid); y=2 [2, 0..0] (non-residue) -> 1 (invalid)
    stb   [r6+0x500], 1
    mov64 r1, 0
    mov64 r2, r6
    add64 r2, 0x500
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x2242
    stb   [r6+0x500], 2
    mov64 r1, 0
    mov64 r2, r6
    add64 r2, 0x500
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2243

    ; Ristretto255 (curve=1): all-zero -> 0 (valid); [1, 0..0] -> 1 (invalid)
    mov64 r1, r6
    add64 r1, 0x500
    mov64 r2, 0
    mov64 r3, 32
    syscall sol_memset_
    mov64 r1, 1
    mov64 r2, r6
    add64 r2, 0x500
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x2244
    stb   [r6+0x500], 1
    mov64 r1, 1
    mov64 r2, r6
    add64 r2, 0x500
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2245

    ; BLS12-381 G1 BE (curve=0x85): [0x40, 0..0] -> 0 (valid); [0xFF, 0..0] -> 1 (invalid)
    stb   [r6+0x500], 0x40
    mov64 r1, 0x85
    mov64 r2, r6
    add64 r2, 0x500
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x2246
    stb   [r6+0x500], 0xFF
    mov64 r1, 0x85
    mov64 r2, r6
    add64 r2, 0x500
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2247

    ; BLS12-381 G2 BE (curve=0x86): [0x40, 0..0] -> 0 (valid); [0xFF, 0..0] -> 1 (invalid)
    stb   [r6+0x500], 0x40
    mov64 r1, 0x86
    mov64 r2, r6
    add64 r2, 0x500
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x2248
    stb   [r6+0x500], 0xFF
    mov64 r1, 0x86
    mov64 r2, r6
    add64 r2, 0x500
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2249

    ; --- 6. Stack height & return data roundtrip ---
    syscall sol_get_stack_height
    jlt r0, 1, syscall_err_height

    ; Set 8-byte return data, read it back with truncation (max=4) and full (max=16)
    lddw r1, 0x1122334455667788
    stxdw [r6+0x2C0], r1
    mov64 r1, r6
    add64 r1, 0x2C0
    mov64 r2, 8
    syscall sol_set_return_data
    EXPECT_EQ r0, 0, 0x221D

    ; Truncated read (dst_max = 4 -> returns full len 8, writes only first 4 bytes!)
    stdw [r6+0x2E0], 0
    mov64 r1, r6
    add64 r1, 0x2E0
    mov64 r2, 4
    mov64 r3, r6
    add64 r3, 0x300
    syscall sol_get_return_data
    EXPECT_EQ r0, 8, 0x221E
    ldxdw r1, [r6+0x2E0]
    EXPECT_EQ r1, 0x0000000055667788, 0x221F

    ; Full read (dst_max = 16 -> returns 8, writes all 8 bytes)
    mov64 r1, r6
    add64 r1, 0x2E0
    mov64 r2, 16
    mov64 r3, r6
    add64 r3, 0x300
    syscall sol_get_return_data
    EXPECT_EQ r0, 8, 0x2220
    ldxdw r1, [r6+0x2E0]
    EXPECT_EQ r1, 0x1122334455667788, 0x2221

    mov64 r0, 0
    exit


syscall_err_rent:
    RET_ERR 0x22F1
syscall_err_esched:
    RET_ERR 0x22F2
syscall_err_height:
    RET_ERR 0x22F3

; ----------------------------------------------------------------------------
; CMD_SYSCALL_MULTI3 (0x31) — V3+ only (SIMD-0645: sol_multi3)
;   Inputs:  r1=a_lo, r2=a_hi, r3=b_lo, r4=b_hi
;   Outputs: r0=prod_lo, r2=prod_hi (wrapping 128-bit multiply)
;   All other registers (r1, r3, r4, r6..r9) MUST remain unchanged!
; ----------------------------------------------------------------------------
cmd_syscall_multi3:
.if HAS_STATIC_SYSCALLS
    ; Case 1: (2^64 - 1) * (2^64 - 1) = (2^128 - 2^65 + 1) -> lo=1, hi=0xFFFFFFFFFFFFFFFE
    lddw r1, 0xFFFFFFFFFFFFFFFF
    mov64 r2, 0
    lddw r3, 0xFFFFFFFFFFFFFFFF
    mov64 r4, 0
    lddw r6, 0xAAAA000000000006
    lddw r7, 0xBBBB000000000007
    syscall sol_multi3
    EXPECT_EQ r0, 0x0000000000000001, 0x2230
    EXPECT_EQ r2, 0xFFFFFFFFFFFFFFFE, 0x2231
    ; Verify r1, r3, r4, r6, r7 untouched
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x2232
    EXPECT_EQ r3, 0xFFFFFFFFFFFFFFFF, 0x2233
    EXPECT_EQ r4, 0x0000000000000000, 0x2234
    EXPECT_EQ r6, 0xAAAA000000000006, 0x2235
    EXPECT_EQ r7, 0xBBBB000000000007, 0x2236

    ; Case 2: Full 128-bit wrapping: (-1_u128) * (-1_u128) = 1_u128 (lo=1, hi=0)
    mov64 r1, -1
    mov64 r2, -1
    mov64 r3, -1
    mov64 r4, -1
    syscall sol_multi3
    EXPECT_EQ r0, 1, 0x2237
    EXPECT_EQ r2, 0, 0x2238

    ; Case 3: (0x00000001_00000000_00000000_00000002) * (0x00000000_00000003_00000000_00000005)
    ; a_lo=2, a_hi=0x100000000, b_lo=5, b_hi=3
    ; lo = 2*5 = 10
    ; hi = a_lo*b_hi + a_hi*b_lo = 2*3 + 0x100000000*5 = 0x0000000500000006
    mov64 r1, 2
    lddw r2, 0x0000000100000000
    mov64 r3, 5
    mov64 r4, 3
    syscall sol_multi3
    EXPECT_EQ r0, 10, 0x2239
    EXPECT_EQ r2, 0x0000000500000006, 0x223A
.endif
    mov64 r0, 0
    exit

; ----------------------------------------------------------------------------
; CMD_SYSCALL_CRYPTO_EXT (0x34)
;   Tests secp256r1 (feature-gated secp256r1_syscall_enabled, BE & LE),
;   SIMD-0284 LE alt_bn128, alt_bn128 G2 ADD & Pairing, and BLS12-381 LE.
; ----------------------------------------------------------------------------
cmd_syscall_crypto_ext:
    lddw  r6, MM_HEAP + H_SCRATCH

    ; --- 1. secp256r1 (curve 0x87 BE & 0x07 LE) ---
    ; Validate G_be -> 0; validate G_le -> 0; validate invalid point -> 1
    mov64 r1, 0x87
    lddw  r2, ro_p256_g_be
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x2260

    mov64 r1, 0x07
    lddw  r2, ro_p256_g_le
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x2261

    ; Corrupt last byte of G_be on heap -> invalid point (ret == 1)
    mov64 r1, r6
    lddw  r2, ro_p256_g_be
    mov64 r3, 64
    syscall sol_memcpy_
    ldxb  r1, [r6+63]
    xor64 r1, 1
    stxb  [r6+63], r1
    mov64 r1, 0x87
    mov64 r2, r6
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2262

    ; Decompress compressed G_be -> matches ro_p256_g_be
    mov64 r1, 0x87
    lddw  r2, ro_p256_g_comp_be
    mov64 r3, r6
    add64 r3, 0x100                 ; out_decomp (64B)
    syscall sol_curve_decompress
    EXPECT_EQ r0, 0, 0x2263
    mov64 r1, r6
    add64 r1, 0x100
    lddw  r2, ro_p256_g_be
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x080
    syscall sol_memcmp_
    ldxw  r1, [r6+0x080]
    EXPECT_EQ r1, 0, 0x2264

    ; ADD: 2G = G + G
    mov64 r1, 0x87
    mov64 r2, 0                     ; ADD
    lddw  r3, ro_p256_g_be
    lddw  r4, ro_p256_g_be
    mov64 r5, r6
    add64 r5, 0x140                 ; out_2G (64B)
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x2265

    ; SUB: 2G - G == G
    mov64 r1, 0x87
    mov64 r2, 1                     ; SUB
    mov64 r3, r6
    add64 r3, 0x140
    lddw  r4, ro_p256_g_be
    mov64 r5, r6
    add64 r5, 0x180                 ; out_G (64B)
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x2266
    mov64 r1, r6
    add64 r1, 0x180
    lddw  r2, ro_p256_g_be
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x080
    syscall sol_memcmp_
    ldxw  r1, [r6+0x080]
    EXPECT_EQ r1, 0, 0x2267

    ; MUL: scalar 2 (BE) * G == 2G
    mov64 r1, r6
    add64 r1, 0x1C0
    mov64 r2, 0
    mov64 r3, 32
    syscall sol_memset_
    stb   [r6+0x1DF], 2             ; scalar = 2 (BE)
    mov64 r1, 0x87
    mov64 r2, 2                     ; MUL
    mov64 r3, r6
    add64 r3, 0x1C0                 ; left = scalar
    lddw  r4, ro_p256_g_be          ; right = point
    mov64 r5, r6
    add64 r5, 0x200                 ; out_mul (64B)
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x2268
    mov64 r1, r6
    add64 r1, 0x200
    mov64 r2, r6
    add64 r2, 0x140
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x080
    syscall sol_memcmp_
    ldxw  r1, [r6+0x080]
    EXPECT_EQ r1, 0, 0x2269

    ; MSM: [2] * [G] == 2G
    mov64 r1, 0x87
    mov64 r2, r6
    add64 r2, 0x1C0                 ; scalars
    lddw  r3, ro_p256_g_be          ; points
    mov64 r4, 1                     ; len = 1
    mov64 r5, r6
    add64 r5, 0x240                 ; out_msm (64B)
    syscall sol_curve_multiscalar_mul
    EXPECT_EQ r0, 0, 0x226A
    mov64 r1, r6
    add64 r1, 0x240
    mov64 r2, r6
    add64 r2, 0x140
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x080
    syscall sol_memcmp_
    ldxw  r1, [r6+0x080]
    EXPECT_EQ r1, 0, 0x226B

    ; --- 2. SIMD-0284 LE alt_bn128 + G2 ADD + Pairing ---
    ; Zero 256B input buffer at r6+0x300
    mov64 r1, r6
    add64 r1, 0x300
    mov64 r2, 0
    mov64 r3, 256
    syscall sol_memset_

    ; G1 ADD LE (0x80): 0 + 0 -> 0 (64B)
    mov64 r1, 0x80
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, 128
    mov64 r4, r6
    add64 r4, 0x400
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 0, 0x226C

    ; G2 ADD BE (4): 0 + 0 -> 0 (128B)
    mov64 r1, 4
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, 256
    mov64 r4, r6
    add64 r4, 0x400
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 0, 0x226D

    ; PAIRING BE (3): 192B zero (identity pair) -> 32B result == 1 (out[31] == 1)
    mov64 r1, 3
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, 192
    mov64 r4, r6
    add64 r4, 0x400
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 0, 0x226E
    ldxb  r1, [r6+0x41F]
    EXPECT_EQ r1, 1, 0x226F

    ; G1 COMPRESS LE (0x80): 64B zero -> 32B zero
    mov64 r1, 0x80
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x400
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x2270

    ; G1 MUL BE (2) & LE (0x82): 1 * G1_gen(1, 2) == G1_gen
    ;   BE input @ r6+0x500 (96B): x=1 ([31]=1), y=2 ([63]=2), s=1 ([95]=1)
    mov64 r1, r6
    add64 r1, 0x500
    mov64 r2, 0
    mov64 r3, 256
    syscall sol_memset_
    stb   [r6+0x51F], 1             ; BE x = 1
    stb   [r6+0x53F], 2             ; BE y = 2
    stb   [r6+0x55F], 1             ; BE scalar = 1
    mov64 r1, 2                     ; G1_MUL_BE
    mov64 r2, r6
    add64 r2, 0x500
    mov64 r3, 96
    mov64 r4, r6
    add64 r4, 0x400
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 0, 0x2273
    ldxb  r1, [r6+0x41F]
    EXPECT_EQ r1, 1, 0x2274
    ldxb  r1, [r6+0x43F]
    EXPECT_EQ r1, 2, 0x2275

    ; G1 COMPRESS BE (0) -> G1 DECOMPRESS BE (1) round-trip on G1_gen
    mov64 r1, 0                     ; G1_COMPRESS_BE
    mov64 r2, r6
    add64 r2, 0x400
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x600                 ; 32B compressed
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x2276
    mov64 r1, 1                     ; G1_DECOMPRESS_BE
    mov64 r2, r6
    add64 r2, 0x600
    mov64 r3, 32
    mov64 r4, r6
    add64 r4, 0x640                 ; 64B decompressed
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x2277
    ldxb  r1, [r6+0x67F]            ; y[31] == 2
    EXPECT_EQ r1, 2, 0x2278

    ; G1 MUL LE (0x82) + G1 COMPRESS LE (0x80) -> G1 DECOMPRESS LE (0x81) on G1_gen LE
    mov64 r1, r6
    add64 r1, 0x500
    mov64 r2, 0
    mov64 r3, 96
    syscall sol_memset_
    stb   [r6+0x500], 1             ; LE x = 1
    stb   [r6+0x520], 2             ; LE y = 2
    stb   [r6+0x540], 1             ; LE scalar = 1
    mov64 r1, 0x82                  ; G1_MUL_LE
    mov64 r2, r6
    add64 r2, 0x500
    mov64 r3, 96
    mov64 r4, r6
    add64 r4, 0x400
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 0, 0x2279
    ldxb  r1, [r6+0x420]            ; LE y[0] == 2
    EXPECT_EQ r1, 2, 0x227A
    mov64 r1, 0x80                  ; G1_COMPRESS_LE
    mov64 r2, r6
    add64 r2, 0x400
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x600
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x227B
    mov64 r1, 0x81                  ; G1_DECOMPRESS_LE
    mov64 r2, r6
    add64 r2, 0x600
    mov64 r3, 32
    mov64 r4, r6
    add64 r4, 0x640
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x227C
    ldxb  r1, [r6+0x660]            ; LE y[0] == 2
    EXPECT_EQ r1, 2, 0x227D

    ; G2 MUL BE (6) & LE (0x86), G2 COMPRESS/DECOMPRESS BE (2,3) & LE (0x82,0x83) on G2 infinity (all zeros)
    mov64 r1, 6                     ; G2_MUL_BE (160B zeros -> 128B zeros)
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, 160
    mov64 r4, r6
    add64 r4, 0x400
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 0, 0x227E
    mov64 r1, 0x86                  ; G2_MUL_LE
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, 160
    mov64 r4, r6
    add64 r4, 0x400
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 0, 0x227F
    mov64 r1, 2                     ; G2_COMPRESS_BE (128B -> 64B)
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, 128
    mov64 r4, r6
    add64 r4, 0x600
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x22E0
    mov64 r1, 3                     ; G2_DECOMPRESS_BE (64B -> 128B)
    mov64 r2, r6
    add64 r2, 0x600
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x640
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x22E1
    mov64 r1, 0x82                  ; G2_COMPRESS_LE (128B -> 64B)
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, 128
    mov64 r4, r6
    add64 r4, 0x600
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x22E2
    mov64 r1, 0x83                  ; G2_DECOMPRESS_LE (64B -> 128B)
    mov64 r2, r6
    add64 r2, 0x600
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x640
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 0, 0x22E3

    ; --- 3. Edwards25519 SUB, Ristretto255 SUB + 1-pt MSM ---
    mov64 r1, r6
    add64 r1, 0x500
    mov64 r2, 0
    mov64 r3, 64
    syscall sol_memset_
    stb   [r6+0x500], 1             ; Ed25519 identity [1, 0..0]
    mov64 r1, 0                     ; EDWARDS
    mov64 r2, 1                     ; SUB
    mov64 r3, r6
    add64 r3, 0x500
    mov64 r4, r6
    add64 r4, 0x500
    mov64 r5, r6
    add64 r5, 0x400
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22E4
    ldxb  r1, [r6+0x400]
    EXPECT_EQ r1, 1, 0x22E5

    ; Ristretto255 SUB (0 - 0 = 0) + 1-point MSM (1 * 0 = 0)
    mov64 r1, 1                     ; RISTRETTO
    mov64 r2, 1                     ; SUB
    mov64 r3, r6
    add64 r3, 0x520                 ; 32B zeros (Ristretto identity)
    mov64 r4, r6
    add64 r4, 0x520
    mov64 r5, r6
    add64 r5, 0x400
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22E6
    mov64 r1, 1                     ; RISTRETTO
    mov64 r2, r6
    add64 r2, 0x500                 ; scalar = 1 LE ([1, 0..0])
    mov64 r3, r6
    add64 r3, 0x520                 ; point = Ristretto identity
    mov64 r4, 1                     ; points_len = 1!
    mov64 r5, r6
    add64 r5, 0x400
    syscall sol_curve_multiscalar_mul
    EXPECT_EQ r0, 0, 0x22E7
    ldxdw r1, [r6+0x400]
    EXPECT_EQ r1, 0, 0x22E8

    ; --- 4. BLS12-381 G1 & G2 (BE & LE): validate, decompress, ADD, SUB, MUL ---
    ; 4a. BLS12-381 G1 LE (0x05) decompress + validate + ADD + SUB + MUL
    stb   [r6+0x32F], 0xC0          ; byte 47 = 0xC0 (LE compressed G1 infinity)
    mov64 r1, 0x05                  ; BLS12_381_G1_LE
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, r6
    add64 r3, 0x400                 ; 96B uncompressed LE infinity ([47]=0x40)
    syscall sol_curve_decompress
    EXPECT_EQ r0, 0, 0x2271
    ldxb  r1, [r6+0x42F]
    EXPECT_EQ r1, 0x40, 0x2272
    mov64 r1, 0x05
    mov64 r2, r6
    add64 r2, 0x400
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x22E9
    ; G1 LE ADD(inf, inf), SUB(inf, inf), MUL(scalar=1, inf)
    mov64 r1, 0x05
    mov64 r2, 0                     ; ADD
    mov64 r3, r6
    add64 r3, 0x400
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22EA
    mov64 r1, 0x05
    mov64 r2, 1                     ; SUB
    mov64 r3, r6
    add64 r3, 0x400
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22EB
    mov64 r1, 0x05
    mov64 r2, 2                     ; MUL(left=scalar[32], right=point[96])
    mov64 r3, r6
    add64 r3, 0x500                 ; LE scalar 1
    mov64 r4, r6
    add64 r4, 0x400                 ; G1 LE inf
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22EC
    ldxb  r1, [r6+0x62F]
    EXPECT_EQ r1, 0x40, 0x22ED

    ; 4b. BLS12-381 G1 BE (0x85) validate + ADD + SUB + MUL
    stb   [r6+0x32F], 0
    mov64 r1, r6
    add64 r1, 0x400
    mov64 r2, 0
    mov64 r3, 192
    syscall sol_memset_
    stb   [r6+0x400], 0x40          ; BE uncompressed G1/G2 infinity ([0]=0x40)
    mov64 r1, 0x85
    mov64 r2, r6
    add64 r2, 0x400
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x22EE
    mov64 r1, 0x85
    mov64 r2, 0                     ; ADD
    mov64 r3, r6
    add64 r3, 0x400
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22EF
    mov64 r1, 0x85
    mov64 r2, 1                     ; SUB
    mov64 r3, r6
    add64 r3, 0x400
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22F0
    mov64 r1, 0x85
    mov64 r2, 2                     ; MUL(scalar=0 BE, inf) -> inf
    mov64 r3, r6
    add64 r3, 0x520                 ; 32B zeros (scalar = 0)
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22F1
    ldxb  r1, [r6+0x600]
    EXPECT_EQ r1, 0x40, 0x22F2

    ; 4c. BLS12-381 G2 BE (0x86): validate + decompress + ADD + SUB + MUL
    mov64 r1, 0x86
    mov64 r2, r6
    add64 r2, 0x400                 ; 192B BE G2 infinity ([0]=0x40)
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x22F3
    stb   [r6+0x300], 0xC0          ; 96B BE compressed G2 infinity
    mov64 r1, 0x86
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, r6
    add64 r3, 0x600                 ; 192B BE uncompressed
    syscall sol_curve_decompress
    EXPECT_EQ r0, 0, 0x22F4
    ldxb  r1, [r6+0x600]
    EXPECT_EQ r1, 0x40, 0x22F5
    mov64 r1, 0x86
    mov64 r2, 0                     ; ADD
    mov64 r3, r6
    add64 r3, 0x400
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22F6
    mov64 r1, 0x86
    mov64 r2, 1                     ; SUB
    mov64 r3, r6
    add64 r3, 0x400
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22F7
    mov64 r1, 0x86
    mov64 r2, 2                     ; MUL
    mov64 r3, r6
    add64 r3, 0x520
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22F8

    ; 4d. BLS12-381 G2 LE (0x06): decompress + validate + ADD + SUB + MUL
    stb   [r6+0x300], 0
    stb   [r6+0x35F], 0xC0          ; byte 95 = 0xC0 (LE compressed G2 infinity)
    mov64 r1, 0x06
    mov64 r2, r6
    add64 r2, 0x300
    mov64 r3, r6
    add64 r3, 0x400                 ; 192B LE uncompressed ([95]=0x40)
    syscall sol_curve_decompress
    EXPECT_EQ r0, 0, 0x22F9
    ldxb  r1, [r6+0x45F]
    EXPECT_EQ r1, 0x40, 0x22FA
    mov64 r1, 0x06
    mov64 r2, r6
    add64 r2, 0x400
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 0, 0x22FB
    mov64 r1, 0x06
    mov64 r2, 0                     ; ADD
    mov64 r3, r6
    add64 r3, 0x400
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22FC
    mov64 r1, 0x06
    mov64 r2, 1                     ; SUB
    mov64 r3, r6
    add64 r3, 0x400
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22FD
    mov64 r1, 0x06
    mov64 r2, 2                     ; MUL
    mov64 r3, r6
    add64 r3, 0x500                 ; LE scalar 1
    mov64 r4, r6
    add64 r4, 0x400
    mov64 r5, r6
    add64 r5, 0x600
    syscall sol_curve_group_op
    EXPECT_EQ r0, 0, 0x22FE
    ldxb  r1, [r6+0x65F]
    EXPECT_EQ r1, 0x40, 0x22FF

    ; --- 5. sol_big_mod_exp: exp==1 (mod reduction divisor) & exp_len==40 (>32B adjusted_exp_len) ---
    mov64 r1, r6
    add64 r1, 0x300
    mov64 r2, 0
    mov64 r3, 192
    syscall sol_memset_
    ; 5a. exp == 1 (2B LE: [1, 0]): 10^1 mod 7 == 3
    stb   [r6+0x300], 10            ; base = 10
    stb   [r6+0x340], 1             ; exp = [1, 0]
    stb   [r6+0x380], 7             ; mod = 7
    mov64 r1, r6
    add64 r1, 0x300
    stxdw [r6+0x700], r1
    stdw  [r6+0x708], 1
    mov64 r1, r6
    add64 r1, 0x340
    stxdw [r6+0x710], r1
    stdw  [r6+0x718], 2             ; exp_len = 2, exp == 1!
    mov64 r1, r6
    add64 r1, 0x380
    stxdw [r6+0x720], r1
    stdw  [r6+0x728], 1
    mov64 r1, r6
    add64 r1, 0x700
    mov64 r2, r6
    add64 r2, 0x780
    syscall sol_big_mod_exp
    EXPECT_EQ r0, 0, 0x2301
    ldxb  r1, [r6+0x780]
    EXPECT_EQ r1, 3, 0x2302

    ; 5b. exp_len == 40 (>32B) with top 32B all zero (exp=2 LE): 3^2 mod 7 == 2
    stb   [r6+0x300], 3
    stb   [r6+0x340], 2
    stdw  [r6+0x718], 40            ; exp_len = 40 (>32B, hits base_term fallback)
    mov64 r1, r6
    add64 r1, 0x700
    mov64 r2, r6
    add64 r2, 0x780
    syscall sol_big_mod_exp
    EXPECT_EQ r0, 0, 0x2303
    ldxb  r1, [r6+0x780]
    EXPECT_EQ r1, 2, 0x2304

    ; 5c. exp_len == 40 (>32B) with high byte set (exp[39]=1): 1^exp mod 7 == 1
    stb   [r6+0x300], 1
    stb   [r6+0x367], 1             ; exp[39] = 1 (inside top 32 bytes!)
    mov64 r1, r6
    add64 r1, 0x700
    mov64 r2, r6
    add64 r2, 0x780
    syscall sol_big_mod_exp
    EXPECT_EQ r0, 0, 0x2305
    ldxb  r1, [r6+0x780]
    EXPECT_EQ r1, 1, 0x2306

    mov64 r0, 0
    exit

; ============================================================================
; CMD_SYSCALL_NEG (0x35) — Syscall negative inputs, error returns & faults
;   [0x35, sub:u8]
;     sub 0: All non-faulting error-return & boundary paths (curve/alt_bn128/
;            poseidon/secp256k1/big_mod_exp empty exp/get_sysvar partial+OOB+
;            unknown/get_epoch_stake unknown/log_data 0/create_pda on-curve)
;     sub 1: sol_log_ invalid UTF-8          -> invalid utf-8 sequence
;     sub 2: sol_curve_validate_point(99)    -> InvalidAttribute
;     sub 3: sol_alt_bn128_group_op(99)      -> InvalidAttribute
;     sub 4: sol_big_mod_exp even modulus    -> InvalidAttribute
;     sub 5: sol_big_mod_exp base_len=513    -> InvalidLength
;     sub 6: sol_poseidon invalid params=1   -> Invalid parameters.
;     sub 7: sol_sha256 vals_len=20001       -> Hashing too many sequences
; ============================================================================
cmd_syscall_neg:
    lddw  r6, MM_HEAP + H_SCRATCH
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    mov64 r3, 0
    jlt   r2, 2, sn_dispatch
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r3, [r1+1]
sn_dispatch:
    jeq   r3, 0, sn_s0_nonfault
    jeq   r3, 1, sn_s1_log_utf8
    jeq   r3, 2, sn_s2_curve_attr
    jeq   r3, 3, sn_s3_bn128_attr
    jeq   r3, 4, sn_s4_modexp_even
    jeq   r3, 5, sn_s5_modexp_len
    jeq   r3, 6, sn_s6_poseidon_params
    jeq   r3, 7, sn_s7_sha_slices
    jeq   r3, 8, sn_s8_poseidon_len
    jeq   r3, 9, sn_s9_inner_sibling
    jeq   r3, 10, sn_s10_poseidon_endian
    jeq   r3, 11, sn_s11_keccak_slices
    jeq   r3, 12, sn_s12_sha512_slices
    RET_ERR 0x22FF

sn_s0_nonfault:
    ; Fill r6+0x000..0x100 with 0xFF (guaranteed off-curve / invalid point bytes)
    mov64 r1, r6
    mov64 r2, 0xFF
    mov64 r3, 128
    syscall sol_memset_

    ; 1. sol_curve_validate_point off-curve on Ed25519(0, y=2), Ristretto(1), BLS12-381 G1(2), secp256r1(0x87)
    mov64 r1, r6
    add64 r1, 0x180
    mov64 r2, 0
    mov64 r3, 32
    syscall sol_memset_
    stb   [r6+0x180], 2             ; y = 2 is guaranteed off-curve on Ed25519!
    mov64 r1, 0
    mov64 r2, r6
    add64 r2, 0x180
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2280
    mov64 r1, 1
    mov64 r2, r6
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2281
    mov64 r1, 0x85
    mov64 r2, r6
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2282
    mov64 r1, 0x87
    mov64 r2, r6
    syscall sol_curve_validate_point
    EXPECT_EQ r0, 1, 0x2283

    ; 2. sol_curve_decompress bad compressed point on BLS12-381 G1(0x85) & secp256r1(0x87, prefix 0x05)
    mov64 r1, 0x85
    mov64 r2, r6
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_curve_decompress
    EXPECT_EQ r0, 1, 0x2284
    stb   [r6+0], 0x05              ; bad SEC1 prefix (valid are 0x02/0x03)
    mov64 r1, 0x87
    mov64 r2, r6
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_curve_decompress
    EXPECT_EQ r0, 1, 0x2285
    stb   [r6+0], 0xFF

    ; 3. sol_curve_group_op off-curve on Ristretto(1, ADD) & secp256r1(0x87, ADD)
    mov64 r1, 1
    mov64 r2, 0
    mov64 r3, r6
    mov64 r4, r6
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_curve_group_op
    EXPECT_EQ r0, 1, 0x2286
    mov64 r1, 0x87
    mov64 r2, 0
    mov64 r3, r6
    mov64 r4, r6
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_curve_group_op
    EXPECT_EQ r0, 1, 0x2287

    ; 4. sol_alt_bn128_group_op: bad length (1) & off-curve 128B on G1 ADD (0)
    mov64 r1, 0
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, r6
    add64 r4, 0x200
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 1, 0x2288
    mov64 r1, 0
    mov64 r2, r6
    mov64 r3, 128
    mov64 r4, r6
    add64 r4, 0x200
    syscall sol_alt_bn128_group_op
    EXPECT_EQ r0, 1, 0x2289

    ; 5. sol_alt_bn128_compression: bad length (1) on G1 COMPRESS (0)
    mov64 r1, 0
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, r6
    add64 r4, 0x200
    syscall sol_alt_bn128_compression
    EXPECT_EQ r0, 1, 0x228A

    ; 6. sol_poseidon: 32B input >= BN254 prime (all-0xFF) -> non-zero error code (no fault)
    stxdw [r6+0x120], r6            ; slice[0].addr = all-0xFF
    stdw  [r6+0x128], 32            ; slice[0].len = 32
    mov64 r1, 0                     ; Bn254X5
    mov64 r2, 0                     ; BigEndian
    mov64 r3, r6
    add64 r3, 0x120
    mov64 r4, 1
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_poseidon
    jne   r0, 0, sn_pos_ok
    RET_ERR 0x228B
sn_pos_ok:

    ; 7. sol_secp256k1_recover: recovery_id=4 -> 2; all-zero sig -> 1
    mov64 r1, r6
    add64 r1, 0x100
    mov64 r2, 0
    mov64 r3, 128
    syscall sol_memset_
    mov64 r1, r6
    add64 r1, 0x100                 ; hash (32B zeros)
    mov64 r2, 4                     ; invalid recovery_id >= 4 -> 2
    mov64 r3, r6
    add64 r3, 0x120                 ; sig (64B zeros)
    mov64 r4, r6
    add64 r4, 0x200
    syscall sol_secp256k1_recover
    EXPECT_EQ r0, 2, 0x228D
    mov64 r1, r6
    add64 r1, 0x100
    mov64 r2, 0                     ; valid recovery_id, invalid all-zero sig -> 1
    mov64 r3, r6
    add64 r3, 0x120
    mov64 r4, r6
    add64 r4, 0x200
    syscall sol_secp256k1_recover
    EXPECT_EQ r0, 3, 0x228E

    ; 8. sol_big_mod_exp: empty exponent (base^0 mod 7 == 1, 2B zero-padded [0x01, 0x00])
    stb   [r6+0x100], 5             ; base = 5
    stb   [r6+0x104], 7             ; mod = 7 (2B LE: [7, 0])
    stb   [r6+0x105], 0
    mov64 r1, r6
    add64 r1, 0x100
    stxdw [r6+0x140], r1            ; base_ptr
    stdw  [r6+0x148], 1             ; base_len = 1
    stxdw [r6+0x150], r1            ; exp_ptr
    stdw  [r6+0x158], 0             ; exp_len = 0!
    mov64 r1, r6
    add64 r1, 0x104
    stxdw [r6+0x160], r1            ; mod_ptr
    stdw  [r6+0x168], 2             ; mod_len = 2
    sth   [r6+0x200], 0xCCCC
    mov64 r1, r6
    add64 r1, 0x140
    mov64 r2, r6
    add64 r2, 0x200
    syscall sol_big_mod_exp
    EXPECT_EQ r0, 0, 0x228F
    ldxh  r1, [r6+0x200]
    EXPECT_EQ r1, 1, 0x2290

    ; 9. sol_get_sysvar: partial read (Clock offset=16, len=8 matches sol_get_clock_sysvar+16), OOB -> 1, unknown -> 2
    mov64 r1, r6
    add64 r1, 0x260
    syscall sol_get_clock_sysvar
    EXPECT_EQ r0, 0, 0x2291
    lddw  r1, ro_me_clock_id
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, 16                    ; offset = 16 (Clock.epoch)
    mov64 r4, 8                     ; len = 8
    syscall sol_get_sysvar
    EXPECT_EQ r0, 0, 0x2291
    ldxdw r1, [r6+0x200]
    ldxdw r2, [r6+0x270]            ; Clock.epoch from sol_get_clock_sysvar
    EXPECT_EQ_REG r1, r2, 0x2292
    lddw  r1, ro_me_clock_id
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, 36                    ; 36 + 8 = 44 > 40 -> OFFSET_LENGTH_TOO_LARGE (1)
    mov64 r4, 8
    syscall sol_get_sysvar
    EXPECT_EQ r0, 1, 0x2293
    mov64 r1, r6
    add64 r1, 0x240
    mov64 r2, 0x99
    mov64 r3, 32
    syscall sol_memset_
    mov64 r1, r6
    add64 r1, 0x240                 ; unknown sysvar id -> SYSVAR_NOT_FOUND (2)
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, 0
    mov64 r4, 8
    syscall sol_get_sysvar
    EXPECT_EQ r0, 2, 0x2294
    ; sol_get_sysvar with sz==0 -> returns 0 early!
    lddw  r1, ro_me_clock_id
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, 0
    mov64 r4, 0
    syscall sol_get_sysvar
    EXPECT_EQ r0, 0, 0x22C9

    ; 10. sol_get_epoch_stake: unknown non-zero vote pubkey -> returns 0
    mov64 r1, r6
    add64 r1, 0x240
    syscall sol_get_epoch_stake
    EXPECT_EQ r0, 0, 0x2295

    ; 11. sol_log_data: 0 slices -> succeeds
    mov64 r1, r6
    mov64 r2, 0
    syscall sol_log_data
    EXPECT_EQ r0, 0, 0x2296

    ; 12. sol_create_program_address: on-curve seed -> returns 1!
    mov64 r7, 0
sn_pda_loop:
    stxb  [r6+0x300], r7
    mov64 r1, r6
    add64 r1, 0x300
    stxdw [r6+0x310], r1
    stdw  [r6+0x318], 1
    mov64 r1, r6
    add64 r1, 0x310
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r6
    add64 r4, 0x340
    mov64 r5, r6
    add64 r5, 0x360
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x2297
    ldxb  r1, [r6+0x360]
    jlt   r1, 255, sn_pda_found
    add64 r7, 1
    jlt   r7, 256, sn_pda_loop
    RET_ERR 0x2298
sn_pda_found:
    add64 r1, 1                     ; bump + 1 is guaranteed ON-CURVE!
    stxb  [r6+0x360], r1
    mov64 r1, r6
    add64 r1, 0x360
    stxdw [r6+0x320], r1
    stdw  [r6+0x328], 1
    mov64 r1, r6
    add64 r1, 0x310
    mov64 r2, 2
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r6
    add64 r4, 0x340
    syscall sol_create_program_address
    EXPECT_EQ r0, 1, 0x2299

    ; 13. Zero-length syscall edge cases (NULL, unmapped, rodata, overlapping, empty hashes, 0-pt MSM, OOB sibling)
    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, 0
    syscall sol_memcpy_
    EXPECT_EQ r0, 0, 0x22B0
    lddw  r1, MM_UNMAPPED
    lddw  r2, MM_UNMAPPED
    mov64 r3, 0
    syscall sol_memcpy_             ; dst==src overlapping AND unmapped, len==0 -> OK!
    EXPECT_EQ r0, 0, 0x22B1
    lddw  r1, ro_magic_qword
    mov64 r2, r6
    mov64 r3, 0
    syscall sol_memcpy_             ; rodata dst, len==0 -> OK!
    EXPECT_EQ r0, 0, 0x22B2
    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, 0
    syscall sol_memmove_
    EXPECT_EQ r0, 0, 0x22B3
    lddw  r1, MM_UNMAPPED
    mov64 r2, 0xAA
    mov64 r3, 0
    syscall sol_memset_
    EXPECT_EQ r0, 0, 0x22B4
    lddw  r1, ro_magic_qword
    mov64 r2, 0xAA
    mov64 r3, 0
    syscall sol_memset_
    EXPECT_EQ r0, 0, 0x22B5
    stw   [r6+0x200], 77
    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, 0
    mov64 r4, r6
    add64 r4, 0x200
    syscall sol_memcmp_
    EXPECT_EQ r0, 0, 0x22B6
    ldxw  r1, [r6+0x200]
    EXPECT_EQ r1, 0, 0x22B7

    ; sol_log_ with len==0 & NULL ptr
    mov64 r1, 0
    mov64 r2, 0
    syscall sol_log_
    EXPECT_EQ r0, 0, 0x22B8

    ; Hash syscalls with vals_len==0 (NULL vals_addr) AND 1 slice {ptr=0, len=0} -> hash("")!
    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_sha256
    EXPECT_EQ r0, 0, 0x22B9
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 0x141cfc9842c4b0e3, 0x22BA ; SHA-256("") first 8B LE
    stdw  [r6+0x180], 0             ; slice[0] = {ptr=NULL, len=0}
    stdw  [r6+0x188], 0
    mov64 r1, r6
    add64 r1, 0x180
    mov64 r2, 1
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_sha256
    EXPECT_EQ r0, 0, 0x22BB
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 0x141cfc9842c4b0e3, 0x22BC

    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_keccak256
    EXPECT_EQ r0, 0, 0x22BD
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 0x3c23f7860146d2c5, 0x22BE ; Keccak-256("") first 8B LE

    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_sha512
    EXPECT_EQ r0, 0, 0x22BF
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 0xbdb8ef7e35e183cf, 0x22C0 ; SHA-512("") first 8B LE

    ; sol_curve_multiscalar_mul with points_len==0 (NULL scalars/points):
    ;   Ed25519(0) -> [0x01, 0..0]; Ristretto(1) -> [0..0]; secp256r1(0x87) -> [0..0]
    mov64 r1, r6
    add64 r1, 0x200
    mov64 r2, 0xAA
    mov64 r3, 64
    syscall sol_memset_
    mov64 r1, 0                     ; Ed25519
    mov64 r2, 0
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_curve_multiscalar_mul
    EXPECT_EQ r0, 0, 0x22C1
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 1, 0x22C2         ; byte 0 == 1, bytes 1..7 == 0
    mov64 r1, 1                     ; Ristretto
    mov64 r2, 0
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_curve_multiscalar_mul
    EXPECT_EQ r0, 0, 0x22C3
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 0, 0x22C4
    mov64 r1, 0x87                  ; secp256r1 BE
    mov64 r2, 0
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_curve_multiscalar_mul
    EXPECT_EQ r0, 0, 0x22C5
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 0, 0x22C6
    ldxdw r1, [r6+0x238]
    EXPECT_EQ r1, 0, 0x22C7

    ; sol_get_processed_sibling_instruction with OOB index=99 -> returns 0
    stdw  [r6+0x200], 0
    stdw  [r6+0x208], 0
    mov64 r1, 99
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, r6
    add64 r3, 0x240
    mov64 r4, r6
    add64 r4, 0x280
    mov64 r5, r6
    add64 r5, 0x2C0
    syscall sol_get_processed_sibling_instruction
    EXPECT_EQ r0, 0, 0x22C8

    mov64 r0, 0
    exit

; sub 1: sol_log_ invalid UTF-8 -> invalid utf-8 sequence
sn_s1_log_utf8:
    stb   [r6+0], 0xFF
    stb   [r6+1], 0xFE
    mov64 r1, r6
    mov64 r2, 2
    syscall sol_log_
    RET_ERR 0x22A1

; sub 2: sol_curve_validate_point invalid curve_id=99 -> InvalidAttribute
sn_s2_curve_attr:
    mov64 r1, 99
    mov64 r2, r6
    syscall sol_curve_validate_point
    RET_ERR 0x22A2

; sub 3: sol_alt_bn128_group_op invalid op=99 -> InvalidAttribute
sn_s3_bn128_attr:
    mov64 r1, 99
    mov64 r2, r6
    mov64 r3, 64
    mov64 r4, r6
    add64 r4, 0x100
    syscall sol_alt_bn128_group_op
    RET_ERR 0x22A3

; sub 4: sol_big_mod_exp even modulus (8) -> InvalidAttribute
sn_s4_modexp_even:
    stb   [r6+0x100], 5
    stb   [r6+0x101], 2
    stb   [r6+0x102], 8             ; even modulus!
    mov64 r1, r6
    add64 r1, 0x100
    stxdw [r6+0x140], r1
    stdw  [r6+0x148], 1
    add64 r1, 1
    stxdw [r6+0x150], r1
    stdw  [r6+0x158], 1
    add64 r1, 1
    stxdw [r6+0x160], r1
    stdw  [r6+0x168], 1
    mov64 r1, r6
    add64 r1, 0x140
    mov64 r2, r6
    add64 r2, 0x200
    syscall sol_big_mod_exp
    RET_ERR 0x22A4

; sub 5: sol_big_mod_exp oversized base_len=513 (>512) -> InvalidLength
sn_s5_modexp_len:
    stb   [r6+0x102], 7
    mov64 r1, r6
    add64 r1, 0x100
    stxdw [r6+0x140], r1
    stdw  [r6+0x148], 513           ; > 512!
    stxdw [r6+0x150], r1
    stdw  [r6+0x158], 1
    add64 r1, 2
    stxdw [r6+0x160], r1
    stdw  [r6+0x168], 1
    mov64 r1, r6
    add64 r1, 0x140
    mov64 r2, r6
    add64 r2, 0x200
    syscall sol_big_mod_exp
    RET_ERR 0x22A5

; sub 6: sol_poseidon invalid params=1 -> Invalid parameters.
sn_s6_poseidon_params:
    mov64 r1, 1                     ; invalid params (only 0=Bn254X5 is valid)
    mov64 r2, 0
    mov64 r3, r6
    mov64 r4, 1
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_poseidon
    RET_ERR 0x22A6

; sub 7: sol_sha256 vals_len=20001 (>20000) -> Hashing too many sequences
sn_s7_sha_slices:
    mov64 r1, r6
    mov64 r2, 20001                 ; > FD_VM_SHA256_MAX_SLICES (20000)!
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_sha256
    RET_ERR 0x22A7

; sub 8: sol_poseidon vals_len=13 (>12) -> InvalidLength
sn_s8_poseidon_len:
    mov64 r1, 0
    mov64 r2, 0
    mov64 r3, r6
    mov64 r4, 13
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_poseidon
    RET_ERR 0x22A8

; sub 9: Inner CPI sibling check (invoked as CPI #2 after CPI #1 = CMD_NOOP with 1 RO account)
;   Tests undersized (data_len=0), oversized (data_len=8), and exact (data_len=1, accounts_len=1) meta!
sn_s9_inner_sibling:
    ; Pass 1: undersized (0 != 1) -> returns 1, sets data_len=1, accounts_len=1, sentinel 0xDD untouched
    stdw  [r6+0x200], 0
    stdw  [r6+0x208], 0
    stb   [r6+0x280], 0xDD
    mov64 r1, 0
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, r6
    add64 r3, 0x240
    mov64 r4, r6
    add64 r4, 0x280
    mov64 r5, r6
    add64 r5, 0x2C0
    syscall sol_get_processed_sibling_instruction
    EXPECT_EQ r0, 1, 0x22D0
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 1, 0x22D1
    ldxdw r1, [r6+0x208]
    EXPECT_EQ r1, 1, 0x22D2
    ldxb  r1, [r6+0x280]
    EXPECT_EQ r1, 0xDD, 0x22D3

    ; Pass 2: oversized (8 != 1) -> exact-match check rejects copy, resets data_len=1, sentinel untouched!
    stdw  [r6+0x200], 8
    stdw  [r6+0x208], 1
    mov64 r1, 0
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, r6
    add64 r3, 0x240
    mov64 r4, r6
    add64 r4, 0x280
    mov64 r5, r6
    add64 r5, 0x2C0
    syscall sol_get_processed_sibling_instruction
    EXPECT_EQ r0, 1, 0x22D4
    ldxdw r1, [r6+0x200]
    EXPECT_EQ r1, 1, 0x22D5
    ldxb  r1, [r6+0x280]
    EXPECT_EQ r1, 0xDD, 0x22D6

    ; Pass 3: exact match (data_len==1, accounts_len==1) -> copies CMD_NOOP (0) + AccountMeta[0]!
    mov64 r1, 0
    mov64 r2, r6
    add64 r2, 0x200
    mov64 r3, r6
    add64 r3, 0x240
    mov64 r4, r6
    add64 r4, 0x280
    mov64 r5, r6
    add64 r5, 0x2C0
    syscall sol_get_processed_sibling_instruction
    EXPECT_EQ r0, 1, 0x22D7
    ldxb  r1, [r6+0x280]
    EXPECT_EQ r1, CMD_NOOP, 0x22D8
    ; Verify AccountMeta[0] (34B @ r6+0x2C0): pubkey[0..8] == prog_id[0..8], is_signer==0, is_writable==0
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    ldxdw r2, [r1+0]
    ldxdw r3, [r6+0x2C0]
    EXPECT_EQ_REG r2, r3, 0x22D9
    ldxb  r2, [r6+0x2E0]            ; is_signer
    EXPECT_EQ r2, 0, 0x22DA
    ldxb  r2, [r6+0x2E1]            ; is_writable
    EXPECT_EQ r2, 0, 0x22DB
    mov64 r0, 0
    exit

; sub 10: sol_poseidon invalid endianness=2 -> Invalid endianness.
sn_s10_poseidon_endian:
    mov64 r1, 0                     ; Bn254X5
    mov64 r2, 2                     ; invalid endianness (only 0=BE, 1=LE)
    mov64 r3, r6
    mov64 r4, 1
    mov64 r5, r6
    add64 r5, 0x200
    syscall sol_poseidon
    RET_ERR 0x22A9

; sub 11: sol_keccak256 vals_len=20001 -> Hashing too many sequences
sn_s11_keccak_slices:
    mov64 r1, r6
    mov64 r2, 20001
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_keccak256
    RET_ERR 0x22AA

; sub 12: sol_sha512 vals_len=20001 -> Hashing too many sequences
sn_s12_sha512_slices:
    mov64 r1, r6
    mov64 r2, 20001
    mov64 r3, r6
    add64 r3, 0x200
    syscall sol_sha512
    RET_ERR 0x22AB
