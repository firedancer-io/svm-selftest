; ============================================================================
; isa_endian.s — Endianness conversion suite (error codes 0x1301..0x13FF)
;
; Covers:
;   - BE16 / BE32 / BE64 (all versions): truncation + byte swap + zero-ext
;   - LE16 / LE32 / LE64 (V0/V1/V3 only): truncation + zero-ext, LE64 no-op
; ============================================================================

.text
test_isa_endian:
    ; --- BE16 / BE32 / BE64 (all versions) ---
    lddw r1, 0xDEADBEEF12345678
    be16 r1
    EXPECT_EQ r1, 0x0000000000007856, 0x1301

    lddw r1, 0xFFFFFFFF0080
    be16 r1
    EXPECT_EQ r1, 0x0000000000008000, 0x1302

    lddw r1, 0xDEADBEEF12345678
    be32 r1
    EXPECT_EQ r1, 0x0000000078563412, 0x1303

    lddw r1, 0xFFFFFFFF00000080
    be32 r1
    EXPECT_EQ r1, 0x0000000080000000, 0x1304

    lddw r1, 0x0123456789ABCDEF
    be64 r1
    EXPECT_EQ r1, 0xEFCDAB8967452301, 0x1305

    ; Double be64 is identity
    be64 r1
    EXPECT_EQ r1, 0x0123456789ABCDEF, 0x1306

    mov64 r1, 0
    be16 r1
    EXPECT_EQ r1, 0, 0x1307
    be32 r1
    EXPECT_EQ r1, 0, 0x1308
    be64 r1
    EXPECT_EQ r1, 0, 0x1309

    ; --- LE16 / LE32 / LE64 (V0/V1/V3 only) ---
.if HAS_LE
    lddw r1, 0xDEADBEEF12345678
    le16 r1
    EXPECT_EQ r1, 0x0000000000005678, 0x130A

    lddw r1, 0xFFFFFFFFFFFF8001
    le16 r1
    EXPECT_EQ r1, 0x0000000000008001, 0x130B

    lddw r1, 0xDEADBEEF12345678
    le32 r1
    EXPECT_EQ r1, 0x0000000012345678, 0x130C

    lddw r1, 0xFFFFFFFF80000001
    le32 r1
    EXPECT_EQ r1, 0x0000000080000001, 0x130D

    lddw r1, 0x0123456789ABCDEF
    le64 r1
    EXPECT_EQ r1, 0x0123456789ABCDEF, 0x130E
.endif

    mov64 r0, 0
    exit
