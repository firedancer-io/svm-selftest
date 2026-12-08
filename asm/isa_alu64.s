; ============================================================================
; isa_alu64.s — Exhaustive ALU64 edge-case suite (error codes 0x1101..0x11FF)
;
; Covers every ALU64 instruction + LDDW (v0/v1/v3) + HOR64 (v2) + NEG64:
;   - ADD64 imm/reg: sign-ext imm, UINT64_MAX+1, INT64_MAX+1, dst==src
;   - SUB64 imm/reg: sign-ext imm, V2 SWAPPED sub64_imm (simm - dst), underflow
;   - OR64 / AND64 / XOR64 imm/reg: sign-ext imm (-1, 0x80000000), dst==src
;   - LSH64 / RSH64 / ARSH64 imm/reg: 0, 1, 31, 32, 63, mod-64 wrap (64, 65, -1)
;   - MOV64 imm/reg: sign-ext imm (0x7FFFFFFF vs 0x80000000 vs -1), dst==src
;   - LDDW (V0/V1/V3): full 64-bit patterns + rodata symbol address
;   - HOR64 (V2): preserves low 32 bits, ORs (not overwrites) high 32 bits
;   - V0/V1/V3 only: NEG64 (incl. INT64_MIN), MUL64 imm/reg,
;       DIV64 imm (SIGN-EXTENDED imm as unsigned u64!), DIV64 reg,
;       MOD64 imm (SIGN-EXTENDED imm as unsigned u64!), MOD64 reg
; ============================================================================

.text
test_isa_alu64:
    ; --- MOV64_IMM (sign-extends 32-bit imm!) ---
    mov64 r1, 0
    EXPECT_EQ r1, 0x0000000000000000, 0x1101

    mov64 r1, 0x7FFFFFFF
    EXPECT_EQ r1, 0x000000007FFFFFFF, 0x1102

    mov64 r1, 0x80000000
    EXPECT_EQ r1, 0xFFFFFFFF80000000, 0x1103

    mov64 r1, -1
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x1104

    ; --- MOV64_REG ---
    lddw r2, 0x0123456789ABCDEF
    mov64 r1, r2
    EXPECT_EQ r1, 0x0123456789ABCDEF, 0x1105
    mov64 r1, r1
    EXPECT_EQ r1, 0x0123456789ABCDEF, 0x1106

    ; --- LDDW (V0/V1/V3) vs HOR64 (V2) ---
.if HAS_LDDW
    lddw r1, 0x0123456789ABCDEF
    EXPECT_EQ r1, 0x0123456789ABCDEF, 0x1107

    lddw r1, 0x8000000000000000
    EXPECT_EQ r1, 0x8000000000000000, 0x1108

    lddw r1, 0x00000000FFFFFFFF
    EXPECT_EQ r1, 0x00000000FFFFFFFF, 0x1109

    lddw r1, 0xFFFFFFFF00000000
    EXPECT_EQ r1, 0xFFFFFFFF00000000, 0x110A

    ; Load rodata address via LDDW and verify first 8 bytes
    lddw r1, ro_magic_qword
    ldxdw r2, [r1+0]
    EXPECT_EQ r2, 0x0123456789ABCDEF, 0x110B
.endif

.if HAS_HOR64
    ; HOR64 preserves low 32 bits and ORs imm<<32 into high 32 bits
    mov32 r1, 0x89ABCDEF
    hor64 r1, 0x01234567
    EXPECT_EQ r1, 0x0123456789ABCDEF, 0x110C

    ; Repeated HOR64 must OR (not replace) existing high bits
    mov32 r1, 0x11223344
    hor64 r1, 0xF000000F
    hor64 r1, 0x0AA00FF0
    EXPECT_EQ r1, 0xFAA00FFF11223344, 0x110D

    ; HOR64 with 0 is a no-op
    hor64 r1, 0
    EXPECT_EQ r1, 0xFAA00FFF11223344, 0x110E
.endif

    ; --- ADD64_IMM / ADD64_REG ---
    lddw r1, 0xFFFFFFFFFFFFFFFF
    add64 r1, 1
    EXPECT_EQ r1, 0x0000000000000000, 0x1110

    lddw r1, 0x7FFFFFFFFFFFFFFF
    add64 r1, 1
    EXPECT_EQ r1, 0x8000000000000000, 0x1111

    ; Negative imm sign-extension: 0 + (-1) == UINT64_MAX
    mov64 r1, 0
    add64 r1, -1
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x1112

    ; 0x80000000 sign-extends to -2^31
    lddw r1, 0x0000000100000000
    add64 r1, 0x80000000
    EXPECT_EQ r1, 0x0000000080000000, 0x1113

    lddw r1, 0x7FFFFFFFFFFFFFFF
    lddw r2, 0x8000000000000002
    add64 r1, r2
    EXPECT_EQ r1, 0x0000000000000001, 0x1114

    ; dst == src
    lddw r1, 0x4000000000000001
    add64 r1, r1
    EXPECT_EQ r1, 0x8000000000000002, 0x1115

    ; --- SUB64_IMM (SWAPPED IN V2: simm - dst!) ---
    mov64 r1, 3
    sub64 r1, 10
.if HAS_SWAP_SUB_IMM
    EXPECT_EQ r1, 0x0000000000000007, 0x1116
.else
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFF9, 0x1116
.endif

    ; Negative imm sign-extension: dst=1, imm=-1 (simm=0xFFFFFFFFFFFFFFFF)
    mov64 r1, 1
    sub64 r1, -1
.if HAS_SWAP_SUB_IMM
    ; V2: (-1) - 1 = -2
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFE, 0x1117
.else
    ; V0/V1/V3: 1 - (-1) = 2
    EXPECT_EQ r1, 0x0000000000000002, 0x1117
.endif

    ; INT64_MIN boundary
    lddw r1, 0x8000000000000000
    sub64 r1, 1
.if HAS_SWAP_SUB_IMM
    ; V2: 1 - INT64_MIN = 0x8000000000000001
    EXPECT_EQ r1, 0x8000000000000001, 0x1118
.else
    ; V0/V1/V3: INT64_MIN - 1 = INT64_MAX
    EXPECT_EQ r1, 0x7FFFFFFFFFFFFFFF, 0x1118
.endif

    ; --- SUB64_REG (always dst - src) ---
    mov64 r1, 0
    mov64 r2, 1
    sub64 r1, r2
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x1119

    lddw r1, 0x8000000000000000
    mov64 r2, 1
    sub64 r1, r2
    EXPECT_EQ r1, 0x7FFFFFFFFFFFFFFF, 0x111A

    lddw r1, 0xFEDCBA9876543210
    sub64 r1, r1
    EXPECT_EQ r1, 0x0000000000000000, 0x111B

    ; --- OR64 / AND64 / XOR64 (sign-extended imm!) ---
    mov64 r1, 0
    or64 r1, 0x80000000
    EXPECT_EQ r1, 0xFFFFFFFF80000000, 0x111C

    lddw r1, 0x0F0F0F0F0F0F0F0F
    lddw r2, 0xF0F0F0F0F0F0F0F0
    or64 r1, r2
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x111D

    lddw r1, 0x123456789ABCDEF0
    and64 r1, -1
    EXPECT_EQ r1, 0x123456789ABCDEF0, 0x111E

    lddw r1, 0x123456789ABCDEF0
    and64 r1, 0x7FFFFFFF
    EXPECT_EQ r1, 0x000000001ABCDEF0, 0x111F

    lddw r1, 0xFF00FF00FF00FF00
    lddw r2, 0x0FF00FF00FF00FF0
    and64 r1, r2
    EXPECT_EQ r1, 0x0F000F000F000F00, 0x1120

    lddw r1, 0x0123456789ABCDEF
    xor64 r1, -1
    EXPECT_EQ r1, 0xFEDCBA9876543210, 0x1121

    lddw r1, 0xAAAAAAAAAAAAAAAA
    lddw r2, 0x5555555555555555
    xor64 r1, r2
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x1122

    xor64 r1, r1
    EXPECT_EQ r1, 0x0000000000000000, 0x1123

    ; --- LSH64 / RSH64 / ARSH64 ---
    mov64 r1, 1
    lsh64 r1, 0
    EXPECT_EQ r1, 0x0000000000000001, 0x1124

    mov64 r1, 1
    lsh64 r1, 32
    EXPECT_EQ r1, 0x0000000100000000, 0x1125

    mov64 r1, 1
    lsh64 r1, 63
    EXPECT_EQ r1, 0x8000000000000000, 0x1126

    ; Shift amount masking (& 63): 64->0, 65->1, -1->63
    lddw r1, 0x0000000000000003
    mov64 r2, 64
    lsh64 r1, r2
    EXPECT_EQ r1, 0x0000000000000003, 0x1127

    lddw r1, 0x0000000000000003
    mov64 r2, 65
    lsh64 r1, r2
    EXPECT_EQ r1, 0x0000000000000006, 0x1128

    mov64 r1, 1
    mov64 r2, -1                    ; low 6 bits == 63
    lsh64 r1, r2
    EXPECT_EQ r1, 0x8000000000000000, 0x1129

    lddw r1, 0x8000000000000000
    rsh64 r1, 0
    EXPECT_EQ r1, 0x8000000000000000, 0x112A

    lddw r1, 0x8000000000000000
    rsh64 r1, 1
    EXPECT_EQ r1, 0x4000000000000000, 0x112B

    lddw r1, 0x8000000000000000
    rsh64 r1, 63
    EXPECT_EQ r1, 0x0000000000000001, 0x112C

    lddw r1, 0x8000000000000000
    mov64 r2, 127                   ; 127 & 63 == 63
    rsh64 r1, r2
    EXPECT_EQ r1, 0x0000000000000001, 0x112D

    lddw r1, 0x8000000000000000
    arsh64 r1, 0
    EXPECT_EQ r1, 0x8000000000000000, 0x112E

    lddw r1, 0x8000000000000000
    arsh64 r1, 1
    EXPECT_EQ r1, 0xC000000000000000, 0x112F

    lddw r1, 0x8000000000000000
    arsh64 r1, 63
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x1130

    lddw r1, 0x7FFFFFFFFFFFFFFF
    arsh64 r1, 63
    EXPECT_EQ r1, 0x0000000000000000, 0x1131

    lddw r1, 0x8000000000000000
    mov64 r2, 126                   ; 126 & 63 == 62
    arsh64 r1, r2
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFE, 0x1132

    ; dst == src shift
    mov64 r1, 3
    lsh64 r1, r1                    ; 3 << 3 == 24
    EXPECT_EQ r1, 24, 0x1133

    ; --- V0 / V1 / V3 ONLY: NEG64, MUL64, DIV64, MOD64 ---
.if HAS_NEG
    mov64 r1, 0
    neg64 r1
    EXPECT_EQ r1, 0x0000000000000000, 0x1134

    mov64 r1, 1
    neg64 r1
    EXPECT_EQ r1, 0xFFFFFFFFFFFFFFFF, 0x1135

    mov64 r1, -1
    neg64 r1
    EXPECT_EQ r1, 0x0000000000000001, 0x1136

    ; Wrapping INT64_MIN negation
    lddw r1, 0x8000000000000000
    neg64 r1
    EXPECT_EQ r1, 0x8000000000000000, 0x1137
.endif

.if !HAS_PQR
    ; MUL64_IMM (sign-extended imm) / MUL64_REG
    lddw r1, 0x0123456789ABCDEF
    mul64 r1, -1
    EXPECT_EQ r1, 0xFEDCBA9876543211, 0x1138

    lddw r1, 0x0000000100000000
    lddw r2, 0x0000000100000000
    mul64 r1, r2
    EXPECT_EQ r1, 0x0000000000000000, 0x1139

    lddw r1, 0xFFFFFFFFFFFFFFFF
    mul64 r1, r1                    ; (-1)*(-1) mod 2^64 == 1
    EXPECT_EQ r1, 0x0000000000000001, 0x113A

    ; DIV64_IMM: imm IS SIGN-EXTENDED to u64!
    ; UINT64_MAX / (-1 -> 0xFFFFFFFFFFFFFFFF) == 1
    lddw r1, 0xFFFFFFFFFFFFFFFF
    div64 r1, -1
    EXPECT_EQ r1, 0x0000000000000001, 0x113B

    ; (UINT64_MAX - 1) / (-1 -> UINT64_MAX) == 0
    lddw r1, 0xFFFFFFFFFFFFFFFE
    div64 r1, -1
    EXPECT_EQ r1, 0x0000000000000000, 0x113C

    ; Unsigned division of UINT64_MAX / 2 == 0x7FFFFFFFFFFFFFFF
    lddw r1, 0xFFFFFFFFFFFFFFFF
    div64 r1, 2
    EXPECT_EQ r1, 0x7FFFFFFFFFFFFFFF, 0x113D

    ; DIV64_REG
    lddw r1, 0xFFFFFFFFFFFFFFFF
    mov64 r2, 10
    div64 r1, r2
    EXPECT_EQ r1, 0x1999999999999999, 0x113E

    lddw r1, 0x8000000000000000
    div64 r1, r1                    ; dst == src -> 1
    EXPECT_EQ r1, 0x0000000000000001, 0x113F

    ; MOD64_IMM: imm IS SIGN-EXTENDED to u64!
    lddw r1, 0xFFFFFFFFFFFFFFFF
    mod64 r1, -1
    EXPECT_EQ r1, 0x0000000000000000, 0x1140

    mov64 r1, 42
    mod64 r1, -1
    EXPECT_EQ r1, 42, 0x1141

    lddw r1, 0xFFFFFFFFFFFFFFFF
    mod64 r1, 10                    ; 18446744073709551615 % 10 == 5
    EXPECT_EQ r1, 5, 0x1142

    ; MOD64_REG
    lddw r1, 0xFFFFFFFFFFFFFFFF
    mov64 r2, 10
    mod64 r1, r2
    EXPECT_EQ r1, 5, 0x1143

    lddw r1, 0x8000000000000000
    mod64 r1, r1                    ; dst == src -> 0
    EXPECT_EQ r1, 0x0000000000000000, 0x1144
.endif

    mov64 r0, 0
    exit
