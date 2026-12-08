; ============================================================================
; isa_alu32.s — Exhaustive ALU32 edge-case suite (error codes 0x1001..0x10FF)
;
; Covers every ALU32 instruction and version-specific semantic edge cases:
;   - ADD32 imm/reg: wraparound, 0x7FFFFFFF+1, dirty upper-32, dst==src
;       V0/V1/V3 sign-extend result; V2 zero-extends result!
;   - SUB32 imm/reg: underflow, INT32_MIN-1, dirty upper-32, dst==src
;       V0/V1/V3: (int)dst - (int)src/imm, sign-extended!
;       V2: sub32_imm is (uint)((int)imm - (int)dst) SWAPPED & zero-extended!
;           sub32_reg is (uint)((int)dst - (int)src) zero-extended!
;   - OR32 / AND32 / XOR32 imm/reg: bit 31 set -> zero-extended, dirty upper-32
;   - LSH32 / RSH32 / ARSH32 imm/reg: 0, 1, 31, mod-32 wrap (32, 33, 63, -1),
;       sign-bit handling, zero-ext of arsh32 negative result, dirty upper-32
;   - MOV32 imm/reg:
;       mov32_imm ALWAYS zero-extends (all versions)
;       mov32_reg zero-extends on V0/V1/V3, SIGN-EXTENDS on V2!
;   - V0/V1/V3 only: NEG32 (zero-ext), MUL32 imm/reg (SIGN-EXT!),
;       DIV32 imm/reg (unsigned, zero-ext), MOD32 imm/reg (unsigned, zero-ext)
; ============================================================================

.text
test_isa_alu32:
    ; --- ADD32_IMM ---
    ; Dirty upper 32 bits must be ignored on input; bit 31 set tests sign vs zero ext
    lddw r1, 0xDEADBEEF7FFFFFFF
    add32 r1, 1
.if HAS_EXPLICIT_SEXT
    EXPECT_EQ r1, 0x0000000080000000, 0x1001
.else
    EXPECT_EQ r1, 0xFFFFFFFF80000000, 0x1001
.endif

    ; 32-bit wraparound: 0xFFFFFFFF + 1 == 0
    lddw r1, 0x12345678FFFFFFFF
    add32 r1, 1
    EXPECT_EQ r1, 0x0000000000000000, 0x1002

    ; Negative immediate: 5 + (-10) = -5 (0xFFFFFFFB)
    lddw r1, 0xAAAA000000000005
    add32 r1, -10
.if HAS_EXPLICIT_SEXT
    EXPECT_EQ r1, 0x00000000FFFFFFFB, 0x1003
.else
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFB, 0x1003
.endif

    ; Positive result clears dirty upper 32 bits in all versions
    lddw r1, 0xCAFEBABE00000010
    add32 r1, 0x20
    EXPECT_EQ r1, 0x0000000000000030, 0x1004

    ; --- ADD32_REG ---
    lddw r1, 0x111111117FFFFFFF
    lddw r2, 0x2222222200000001
    add32 r1, r2
.if HAS_EXPLICIT_SEXT
    EXPECT_EQ r1, 0x0000000080000000, 0x1005
.else
    EXPECT_EQ r1, 0xFFFFFFFF80000000, 0x1005
.endif

    ; dst == src aliasing: 0x40000000 + 0x40000000 = 0x80000000
    lddw r1, 0x9999999940000000
    add32 r1, r1
.if HAS_EXPLICIT_SEXT
    EXPECT_EQ r1, 0x0000000080000000, 0x1006
.else
    EXPECT_EQ r1, 0xFFFFFFFF80000000, 0x1006
.endif

    ; --- SUB32_IMM (SWAPPED IN V2: imm - dst!) ---
    lddw r1, 0xDEAD000000000003
    sub32 r1, 10
.if HAS_SWAP_SUB_IMM
    ; V2: 10 - 3 = 7
    EXPECT_EQ r1, 0x0000000000000007, 0x1007
.else
    ; V0/V1/V3: 3 - 10 = -7 (sign-extended)
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFF9, 0x1007
.endif

    ; V2 negative result via sub32_imm: 3 - 10 = -7 (zero-extended)
    ; V0/V1/V3 positive result: 10 - 3 = 7
    lddw r1, 0xDEAD00000000000A
    sub32 r1, 3
.if HAS_SWAP_SUB_IMM
    EXPECT_EQ r1, 0x00000000FFFFFFF9, 0x1008
.else
    EXPECT_EQ r1, 0x0000000000000007, 0x1008
.endif

    ; INT32_MIN edge case: 0x80000000 and 1
    lddw r1, 0x0000000080000000
    sub32 r1, 1
.if HAS_SWAP_SUB_IMM
    ; V2: 1 - (-2^31) = 0x80000001 (zero-extended)
    EXPECT_EQ r1, 0x0000000080000001, 0x1009
.else
    ; V0/V1/V3: 0x80000000 - 1 = 0x7FFFFFFF
    EXPECT_EQ r1, 0x000000007FFFFFFF, 0x1009
.endif

    ; --- SUB32_REG (NOT swapped in V2, always dst - src!) ---
    lddw r1, 0xAAAA000000000003
    lddw r2, 0xBBBB00000000000A
    sub32 r1, r2
.if HAS_EXPLICIT_SEXT
    EXPECT_EQ r1, 0x00000000FFFFFFF9, 0x100A
.else
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFF9, 0x100A
.endif

    ; dst == src -> 0
    lddw r1, 0xFFFF000012345678
    sub32 r1, r1
    EXPECT_EQ r1, 0x0000000000000000, 0x100B

    ; --- OR32_IMM / OR32_REG (always zero-extends!) ---
    lddw r1, 0xFFFFFFFF0000000F
    or32 r1, 0x800000F0
    EXPECT_EQ r1, 0x00000000800000FF, 0x100C

    lddw r1, 0xAAAAAAAA00FF00FF
    lddw r2, 0x55555555F000F000
    or32 r1, r2
    EXPECT_EQ r1, 0x00000000F0FFF0FF, 0x100D

    lddw r1, 0x123456789ABCDEF0
    or32 r1, r1
    EXPECT_EQ r1, 0x000000009ABCDEF0, 0x100E

    ; --- AND32_IMM / AND32_REG (always zero-extends!) ---
    lddw r1, 0xFFFFFFFF80001234
    and32 r1, 0x8000FFFF
    EXPECT_EQ r1, 0x0000000080001234, 0x100F

    lddw r1, 0xFFFFFFFFF0F0F0F0
    lddw r2, 0xFFFFFFFF88888888
    and32 r1, r2
    EXPECT_EQ r1, 0x0000000080808080, 0x1010

    lddw r1, 0xCAFEBABE87654321
    and32 r1, r1
    EXPECT_EQ r1, 0x0000000087654321, 0x1011

    ; --- XOR32_IMM / XOR32_REG (always zero-extends!) ---
    lddw r1, 0xFFFFFFFF00000000
    xor32 r1, -1
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1012

    lddw r1, 0xAAAAAAAA12345678
    lddw r2, 0x55555555FFFFFFFF
    xor32 r1, r2
    EXPECT_EQ r1, 0x00000000EDCBA987, 0x1013

    lddw r1, 0xDEADBEEFCAFEBABE
    xor32 r1, r1
    EXPECT_EQ r1, 0x0000000000000000, 0x1014

    ; --- LSH32_IMM / LSH32_REG ---
    lddw r1, 0xFFFFFFFF80000001
    lsh32 r1, 0
    EXPECT_EQ r1, 0x0000000080000001, 0x1015

    lddw r1, 0xFFFFFFFF80000001
    lsh32 r1, 1
    EXPECT_EQ r1, 0x0000000000000002, 0x1016

    lddw r1, 0xFFFFFFFF00000001
    lsh32 r1, 31
    EXPECT_EQ r1, 0x0000000080000000, 0x1017

    ; Shift amount masking (& 31): 32 -> 0, 33 -> 1, 0xFFFFFFFF -> 31
    lddw r1, 0xFFFFFFFF00000003
    mov64 r2, 32
    lsh32 r1, r2
    EXPECT_EQ r1, 0x0000000000000003, 0x1018

    lddw r1, 0xFFFFFFFF00000003
    lddw r2, 0x1234567800000021     ; low 5 bits == 1
    lsh32 r1, r2
    EXPECT_EQ r1, 0x0000000000000006, 0x1019

    lddw r1, 0xFFFFFFFF00000001
    mov64 r2, -1                    ; low 5 bits == 31
    lsh32 r1, r2
    EXPECT_EQ r1, 0x0000000080000000, 0x101A

    ; dst == src: 3 << (3 & 31) = 24
    lddw r1, 0xAAAAAAAA00000003
    lsh32 r1, r1
    EXPECT_EQ r1, 0x0000000000000018, 0x101B

    ; --- RSH32_IMM / RSH32_REG (logical, ignores upper 32 bits!) ---
    lddw r1, 0xFFFFFFFF80000000
    rsh32 r1, 0
    EXPECT_EQ r1, 0x0000000080000000, 0x101C

    lddw r1, 0xFFFFFFFF80000000
    rsh32 r1, 1
    EXPECT_EQ r1, 0x0000000040000000, 0x101D

    lddw r1, 0xFFFFFFFF80000000
    rsh32 r1, 31
    EXPECT_EQ r1, 0x0000000000000001, 0x101E

    lddw r1, 0xFFFFFFFF80000000
    mov64 r2, 33                    ; 33 & 31 == 1
    rsh32 r1, r2
    EXPECT_EQ r1, 0x0000000040000000, 0x101F

    lddw r1, 0xFFFFFFFF00000004
    rsh32 r1, r1                    ; 4 >> 4 == 0
    EXPECT_EQ r1, 0x0000000000000000, 0x1020

    ; --- ARSH32_IMM / ARSH32_REG (signed 32-bit shift, ZERO-extended to 64!) ---
    lddw r1, 0xAAAAAAAA80000000
    arsh32 r1, 0
    EXPECT_EQ r1, 0x0000000080000000, 0x1021

    lddw r1, 0xAAAAAAAA80000000
    arsh32 r1, 1
    EXPECT_EQ r1, 0x00000000C0000000, 0x1022

    lddw r1, 0xAAAAAAAA80000000
    arsh32 r1, 31
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1023

    lddw r1, 0xFFFFFFFF7FFFFFFF
    arsh32 r1, 1
    EXPECT_EQ r1, 0x000000003FFFFFFF, 0x1024

    lddw r1, 0xAAAAAAAA80000000
    mov64 r2, 63                    ; 63 & 31 == 31
    arsh32 r1, r2
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1025

    lddw r1, 0xAAAAAAAA80000004
    arsh32 r1, r1                   ; 0x80000004 >>s 4 == 0xF8000000
    EXPECT_EQ r1, 0x00000000F8000000, 0x1026

    ; --- MOV32_IMM (always zero-extends in ALL versions) ---
    lddw r1, 0xFFFFFFFFFFFFFFFF
    mov32 r1, -1
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1027

    lddw r1, 0xFFFFFFFFFFFFFFFF
    mov32 r1, 0x80000000
    EXPECT_EQ r1, 0x0000000080000000, 0x1028

    ; --- MOV32_REG (zero-ext in V0/V1/V3; SIGN-EXT in V2!) ---
    lddw r2, 0x1234567880000001
    mov32 r1, r2
.if HAS_EXPLICIT_SEXT
    EXPECT_EQ r1, 0xFFFFFFFF80000001, 0x1029
.else
    EXPECT_EQ r1, 0x0000000080000001, 0x1029
.endif

    ; Positive 32-bit value clears upper 32 bits in all versions
    lddw r2, 0xFFFFFFFF7FFFFFFF
    mov32 r1, r2
    EXPECT_EQ r1, 0x000000007FFFFFFF, 0x102A

    ; dst == src
    lddw r1, 0x11111111FFFFFFFF
    mov32 r1, r1
.if HAS_EXPLICIT_SEXT
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x102B
.else
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x102B
.endif

    ; --- V0 / V1 / V3 ONLY: NEG32, MUL32, DIV32, MOD32 ---
.if HAS_NEG
    ; NEG32 (zero-extended!)
    lddw r1, 0xFFFFFFFF00000000
    neg32 r1
    EXPECT_EQ r1, 0x0000000000000000, 0x1030

    lddw r1, 0xFFFFFFFF00000001
    neg32 r1
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1031

    lddw r1, 0x1234567880000000
    neg32 r1
    EXPECT_EQ r1, 0x0000000080000000, 0x1032

    lddw r1, 0x12345678FFFFFFFF
    neg32 r1
    EXPECT_EQ r1, 0x0000000000000001, 0x1033
.endif

.if !HAS_PQR
    ; MUL32_IMM / MUL32_REG (NOTE: SIGN-EXTENDED 32-bit product!)
    lddw r1, 0xAAAAAAAA40000000
    mul32 r1, 2
    EXPECT_EQ r1, 0xFFFFFFFF80000000, 0x1034

    lddw r1, 0xBBBBBBBBFFFFFFFE     ; -2
    mul32 r1, 3
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFA, 0x1035

    lddw r1, 0xCCCCCCCCFFFFFFFE     ; -2
    mul32 r1, -3
    EXPECT_EQ r1, 0x0000000000000006, 0x1036

    lddw r1, 0x1111111180000000
    lddw r2, 0x22222222FFFFFFFF     ; -1
    mul32 r1, r2
    EXPECT_EQ r1, 0xFFFFFFFF80000000, 0x1037

    ; dst == src: 0x00010000 * 0x00010000 == 0 (mod 2^32)
    lddw r1, 0xFFFFFFFF00010000
    mul32 r1, r1
    EXPECT_EQ r1, 0x0000000000000000, 0x1038

    ; DIV32_IMM / DIV32_REG (UNSIGNED 32-bit, zero-extended!)
    lddw r1, 0xAAAAAAAAFFFFFFFF
    div32 r1, 2
    EXPECT_EQ r1, 0x000000007FFFFFFF, 0x1039

    lddw r1, 0xAAAAAAAAFFFFFFFF
    div32 r1, -1                    ; divisor = 0xFFFFFFFF unsigned -> 1
    EXPECT_EQ r1, 0x0000000000000001, 0x103A

    lddw r1, 0x1111111100000064     ; 100
    lddw r2, 0x2222222200000007     ; 7
    div32 r1, r2
    EXPECT_EQ r1, 0x000000000000000E, 0x103B

    ; dst == src -> 1
    lddw r1, 0xCAFEBABE12345678
    div32 r1, r1
    EXPECT_EQ r1, 0x0000000000000001, 0x103C

    ; MOD32_IMM / MOD32_REG (UNSIGNED 32-bit, zero-extended!)
    lddw r1, 0xAAAAAAAAFFFFFFFF
    mod32 r1, 10                    ; 4294967295 % 10 == 5
    EXPECT_EQ r1, 0x0000000000000005, 0x103D

    lddw r1, 0xAAAAAAAAFFFFFFFE
    mod32 r1, -1                    ; 0xFFFFFFFE % 0xFFFFFFFF == 0xFFFFFFFE
    EXPECT_EQ r1, 0x00000000FFFFFFFE, 0x103E

    lddw r1, 0x1111111100000064     ; 100
    lddw r2, 0x2222222200000007     ; 7
    mod32 r1, r2
    EXPECT_EQ r1, 0x0000000000000002, 0x103F

    ; dst == src -> 0
    lddw r1, 0xCAFEBABE12345678
    mod32 r1, r1
    EXPECT_EQ r1, 0x0000000000000000, 0x1040
.endif

    mov64 r0, 0
    exit
