; ============================================================================
; isa_pqr.s — Exhaustive SBPF V2 PQR instruction suite (error codes 0x1201..0x12FF)
;
; Tests ALL 24 SIMD-0174 PQR opcodes on V2 (returns 0 immediately on V0/V1/V3):
;   - LMUL32 imm/reg  (0x86 / 0x8e): zero-extended 32-bit low product
;   - LMUL64 imm/reg  (0x96 / 0x9e): sign-extended imm, 64-bit low product
;   - UHMUL64 imm/reg (0x36 / 0x3e): ZERO-EXTENDED imm! High 64 bits of u128
;   - SHMUL64 imm/reg (0xb6 / 0xbe): SIGN-EXTENDED imm! High 64 bits of i128
;   - UDIV32 imm/reg  (0x46 / 0x4e): unsigned 32-bit, zero-ext
;   - UDIV64 imm/reg  (0x56 / 0x5e): ZERO-EXTENDED imm! (Unlike V0 div64_imm!)
;   - UREM32 imm/reg  (0x66 / 0x6e): unsigned 32-bit, zero-ext
;   - UREM64 imm/reg  (0x76 / 0x7e): ZERO-EXTENDED imm!
;   - SDIV32 imm/reg  (0xc6 / 0xce): signed 32-bit trunc-to-zero, ZERO-EXT to 64
;   - SDIV64 imm/reg  (0xd6 / 0xde): signed 64-bit trunc-to-zero, sign-ext imm
;   - SREM32 imm/reg  (0xe6 / 0xee): signed 32-bit rem, ZERO-EXT to 64
;   - SREM64 imm/reg  (0xf6 / 0xfe): signed 64-bit rem, sign-ext imm
; ============================================================================

.text
test_isa_pqr:
.if HAS_PQR
    ; --- LMUL32 imm / reg (ZERO-extended, unlike V0 mul32!) ---
    lddw r1, 0xAAAAAAAA40000000
    lmul32 r1, 2
    EXPECT_EQ r1, 0x0000000080000000, 0x1201

    lddw r1, 0xBBBBBBBBFFFFFFFF
    lmul32 r1, -1                   ; (-1)*(-1) mod 2^32 == 1
    EXPECT_EQ r1, 0x0000000000000001, 0x1202

    lddw r1, 0xCCCCCCCCFFFFFFFE     ; -2
    lddw r2, 0xDDDDDDDD00000003     ; +3
    lmul32 r1, r2
    EXPECT_EQ r1, 0x00000000FFFFFFFA, 0x1203

    lddw r1, 0x1234567800010000
    lmul32 r1, r1
    EXPECT_EQ r1, 0x0000000000000000, 0x1204

    ; --- LMUL64 imm / reg (imm sign-extended) ---
    lddw r1, 0x0123456789ABCDEF
    lmul64 r1, -1
    EXPECT_EQ r1, 0xFEDCBA9876543211, 0x1205

    lddw r1, 0xFFFFFFFFFFFFFFFF
    lddw r2, 0xFFFFFFFFFFFFFFFF
    lmul64 r1, r2
    EXPECT_EQ r1, 0x0000000000000001, 0x1206

    lddw r1, 0x0000000100000000
    lmul64 r1, r1
    EXPECT_EQ r1, 0x0000000000000000, 0x1207

    ; --- UHMUL64 imm / reg (imm is ZERO-EXTENDED!) ---
    ; (2^64 - 1) * 0xFFFFFFFF = 0xFFFFFFFE_FFFFFFFF_00000001 -> hi64 = 0x00000000FFFFFFFE
    lddw r1, 0xFFFFFFFFFFFFFFFF
    uhmul64 r1, 0xFFFFFFFF
    EXPECT_EQ r1, 0x00000000FFFFFFFE, 0x1208

    ; 0x8000000000000000 * 2 = 2^64 -> hi64 = 1
    lddw r1, 0x8000000000000000
    uhmul64 r1, 2
    EXPECT_EQ r1, 0x0000000000000001, 0x1209

    ; UHMUL64_REG: (2^64 - 1) * (2^64 - 1) = 2^128 - 2^65 + 1 -> hi64 = 0xFFFFFFFFFFFFFFFE
    lddw r1, 0xFFFFFFFFFFFFFFFF
    lddw r2, 0xFFFFFFFFFFFFFFFF
    uhmul64 r1, r2
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFE, 0x120A

    ; dst == src: 0x8000000000000000^2 = 2^126 -> hi64 = 0x4000000000000000
    lddw r1, 0x8000000000000000
    uhmul64 r1, r1
    EXPECT_EQ r1, 0x4000000000000000, 0x120B

    ; --- SHMUL64 imm / reg (imm is SIGN-EXTENDED!) ---
    ; (-1) * 1 = -1 -> hi64 = 0xFFFFFFFFFFFFFFFF
    mov64 r1, -1
    shmul64 r1, 1
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x120C

    ; (-1) * (-1) = +1 -> hi64 = 0
    mov64 r1, -1
    shmul64 r1, -1
    EXPECT_EQ r1, 0x0000000000000000, 0x120D

    ; INT64_MIN * (-1) = +2^63 -> hi64 = 0!
    lddw r1, 0x8000000000000000
    shmul64 r1, -1
    EXPECT_EQ r1, 0x0000000000000000, 0x120E

    ; INT64_MIN * 2 = -2^64 -> hi64 = -1 (0xFFFFFFFFFFFFFFFF)
    lddw r1, 0x8000000000000000
    shmul64 r1, 2
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x120F

    ; SHMUL64_REG: INT64_MIN * INT64_MIN = +2^126 -> hi64 = 0x4000000000000000
    lddw r1, 0x8000000000000000
    shmul64 r1, r1
    EXPECT_EQ r1, 0x4000000000000000, 0x1210

    ; INT64_MAX * INT64_MAX = (2^63-1)^2 = 2^126 - 2^64 + 1 -> hi64 = 0x3FFFFFFFFFFFFFFF
    lddw r1, 0x7FFFFFFFFFFFFFFF
    lddw r2, 0x7FFFFFFFFFFFFFFF
    shmul64 r1, r2
    EXPECT_EQ r1, 0x3FFFFFFFFFFFFFFF, 0x1211

    ; --- UDIV32 imm / reg ---
    lddw r1, 0xDEAD0000FFFFFFFF
    udiv32 r1, 2
    EXPECT_EQ r1, 0x000000007FFFFFFF, 0x1212

    lddw r1, 0x1111111100000064
    lddw r2, 0x2222222200000007
    udiv32 r1, r2
    EXPECT_EQ r1, 0x000000000000000E, 0x1213

    ; --- UDIV64 imm / reg (ZERO-EXTENDED imm — critical difference vs V0!) ---
    ; UINT64_MAX / 0x00000000FFFFFFFF = 0x0000000100000001 (NOT 1!)
    lddw r1, 0xFFFFFFFFFFFFFFFF
    udiv64 r1, 0xFFFFFFFF
    EXPECT_EQ r1, 0x0000000100000001, 0x1214

    lddw r1, 0xFFFFFFFFFFFFFFFF
    mov64 r2, -1                    ; reg holds full UINT64_MAX -> quotient = 1
    udiv64 r1, r2
    EXPECT_EQ r1, 0x0000000000000001, 0x1215

    ; --- UREM32 imm / reg ---
    lddw r1, 0xDEAD0000FFFFFFFF
    urem32 r1, 10
    EXPECT_EQ r1, 0x0000000000000005, 0x1216

    lddw r1, 0x1111111100000064
    lddw r2, 0x2222222200000007
    urem32 r1, r2
    EXPECT_EQ r1, 0x0000000000000002, 0x1217

    ; --- UREM64 imm / reg (ZERO-EXTENDED imm!) ---
    ; (2^64 - 1) % 0xFFFFFFFF == 0 (since 2^64 - 1 = (2^32+1)*(2^32-1))
    lddw r1, 0xFFFFFFFFFFFFFFFF
    urem64 r1, 0xFFFFFFFF
    EXPECT_EQ r1, 0x0000000000000000, 0x1218

    ; (2^64 - 2) % 0xFFFFFFFF == 0xFFFFFFFE
    lddw r1, 0xFFFFFFFFFFFFFFFE
    urem64 r1, 0xFFFFFFFF
    EXPECT_EQ r1, 0x00000000FFFFFFFE, 0x1219

    lddw r1, 0xFFFFFFFFFFFFFFFF
    mov64 r2, 10
    urem64 r1, r2
    EXPECT_EQ r1, 5, 0x121A

    ; --- SDIV32 imm / reg (signed 32-bit, ZERO-EXTENDED to 64!) ---
    ; +7 / +3 = +2
    lddw r1, 0xAAAA000000000007
    sdiv32 r1, 3
    EXPECT_EQ r1, 0x0000000000000002, 0x121B

    ; -7 / +3 = -2 (0x00000000FFFFFFFE)
    lddw r1, 0xAAAA0000FFFFFFF9
    sdiv32 r1, 3
    EXPECT_EQ r1, 0x00000000FFFFFFFE, 0x121C

    ; +7 / -3 = -2
    lddw r1, 0xAAAA000000000007
    sdiv32 r1, -3
    EXPECT_EQ r1, 0x00000000FFFFFFFE, 0x121D

    ; -7 / -3 = +2
    lddw r1, 0xAAAA0000FFFFFFF9
    sdiv32 r1, -3
    EXPECT_EQ r1, 0x0000000000000002, 0x121E

    ; INT32_MIN / 2 = 0xC0000000 (zero-ext)
    lddw r1, 0xDEAD000080000000
    sdiv32 r1, 2
    EXPECT_EQ r1, 0x00000000C0000000, 0x121F

    ; SDIV32_REG: -7 / +3 = -2, dirty upper 32 bits ignored
    lddw r1, 0x11111111FFFFFFF9
    lddw r2, 0x2222222200000003
    sdiv32 r1, r2
    EXPECT_EQ r1, 0x00000000FFFFFFFE, 0x1220

    ; INT32_MAX / -1 = -INT32_MAX (0x80000001) — does NOT overflow!
    lddw r1, 0x000000007FFFFFFF
    mov64 r2, -1
    sdiv32 r1, r2
    EXPECT_EQ r1, 0x0000000080000001, 0x1221

    ; --- SREM32 imm / reg (sign matches dividend, ZERO-EXTENDED!) ---
    ; -7 % +3 = -1 (0x00000000FFFFFFFF)
    lddw r1, 0xAAAA0000FFFFFFF9
    srem32 r1, 3
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1222

    ; +7 % -3 = +1
    lddw r1, 0xAAAA000000000007
    srem32 r1, -3
    EXPECT_EQ r1, 0x0000000000000001, 0x1223

    ; -7 % -3 = -1
    lddw r1, 0xAAAA0000FFFFFFF9
    srem32 r1, -3
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1224

    ; SREM32_REG
    lddw r1, 0x11111111FFFFFFF9
    lddw r2, 0x2222222200000003
    srem32 r1, r2
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1225

    ; --- SDIV64 imm / reg ---
    mov64 r1, -7
    sdiv64 r1, 3
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFE, 0x1226

    mov64 r1, 7
    sdiv64 r1, -3
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFE, 0x1227

    mov64 r1, -7
    sdiv64 r1, -3
    EXPECT_EQ r1, 2, 0x1228

    ; INT64_MIN / 2 = 0xC000000000000000
    lddw r1, 0x8000000000000000
    sdiv64 r1, 2
    EXPECT_EQ r1, 0xC000000000000000, 0x1229

    ; INT64_MAX / -1 = -INT64_MAX (0x8000000000000001) — does NOT overflow!
    lddw r1, 0x7FFFFFFFFFFFFFFF
    mov64 r2, -1
    sdiv64 r1, r2
    EXPECT_EQ r1, 0x8000000000000001, 0x122A

    ; SDIV64_REG: dst == src -> 1
    lddw r1, 0x8000000000000000
    sdiv64 r1, r1
    EXPECT_EQ r1, 1, 0x122B

    ; --- SREM64 imm / reg ---
    mov64 r1, -7
    srem64 r1, 3
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x122C

    mov64 r1, 7
    srem64 r1, -3
    EXPECT_EQ r1, 1, 0x122D

    mov64 r1, -7
    srem64 r1, -3
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x122E

    lddw r1, 0x8000000000000000
    mov64 r2, 3                     ; -2^63 % 3 = -2 (since 2^63 = 2 mod 3)
    srem64 r1, r2
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFE, 0x122F

    lddw r1, 0x8000000000000000
    srem64 r1, r1                   ; dst == src -> 0
    EXPECT_EQ r1, 0, 0x1230
.endif

    mov64 r0, 0
    exit
