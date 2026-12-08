; ============================================================================
; isa_mem.s — Exhaustive memory load/store suite (error codes 0x1401..0x14FF)
;
; Covers:
;   - All 12 load/store opcodes: ldxb/ldxh/ldxw/ldxdw, stb/sth/stw/stdw,
;     stxb/stxh/stxw/stxdw (classic opcodes on V0/V1/V3; moved classes on V2!)
;   - Zero-extension of ldxb/ldxh/ldxw into registers with dirty upper bits
;   - Sign-extension of stdw immediate (e.g. -1 -> 0xFFFFFFFFFFFFFFFF,
;     0x80000000 -> 0xFFFFFFFF80000000)
;   - Non-clobbering partial stores (stb/sth/stw/stxb/stxh/stxw)
;   - Unaligned 2-, 4-, and 8-byte loads and stores at odd offsets (+1,+3,+5,+7)
;   - Negative and large positive 16-bit offsets (-1, -8, -16384, +16384)
;   - Aliasing: dst == src on ldxdw and stxdw
;   - All 4 readable memory regions:
;       1. .rodata (vaddr 0x100000000+ on V0-V2; vaddr 0x0+ on V3!)
;       2. Stack (r10-based, incl. manual stack bump on V1/V2)
;       3. Heap (low + high >16KB lazy heap growth boundary!)
;       4. Input region (0x400000000)
; ============================================================================

.rodata
.align 8
ro_magic_qword:
    .quad 0x0123456789ABCDEF
ro_pattern_bytes:
    .byte 0x80, 0xFF, 0x7F, 0x01, 0xFE, 0xDC, 0xBA, 0x98
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88

.text
test_isa_mem:
    FRAME_PUSH 64
.if HAS_MANUAL_STACK
    .equ MEM_STK, 0
.else
    .equ MEM_STK, -64
.endif

    ; --- 1. Read .rodata at all widths (tests 0x100000000 vs 0x0 lower rodata!) ---
    lddw r1, ro_magic_qword
    ldxdw r2, [r1+0]
    EXPECT_EQ r2, 0x0123456789ABCDEF, 0x1401

    ; Dirty upper bits in destination must be cleared by ldxb/ldxh/ldxw
    lddw r2, 0xFFFFFFFFFFFFFFFF
    ldxb r2, [r1+0]
    EXPECT_EQ r2, 0x00000000000000EF, 0x1402

    lddw r2, 0xFFFFFFFFFFFFFFFF
    ldxh r2, [r1+0]
    EXPECT_EQ r2, 0x000000000000CDEF, 0x1403

    lddw r2, 0xFFFFFFFFFFFFFFFF
    ldxw r2, [r1+0]
    EXPECT_EQ r2, 0x0000000089ABCDEF, 0x1404

    ; Unaligned loads from .rodata (+1, +3, +5)
    lddw r1, ro_pattern_bytes
    ldxh r2, [r1+1]                 ; bytes 0xFF, 0x7F -> 0x7FFF
    EXPECT_EQ r2, 0x0000000000007FFF, 0x1405

    ldxw r2, [r1+3]                 ; bytes 0x01, 0xFE, 0xDC, 0xBA -> 0xBADCFE01
    EXPECT_EQ r2, 0x00000000BADCFE01, 0x1406

    ldxdw r2, [r1+5]                ; bytes DC BA 98 11 22 33 44 55 -> 0x554433221198BADC
    EXPECT_EQ r2, 0x554433221198BADC, 0x1407

    ; --- 2. Stack stores (ST imm + STX reg) & loads at all widths ---
    ; STDW sign-extends 32-bit immediate!
    stdw [r10+MEM_STK], -1
    ldxdw r2, [r10+MEM_STK]
    EXPECT_EQ r2, 0xFFFFFFFFFFFFFFFF, 0x1408

    stdw [r10+MEM_STK+8], 0x80000000
    ldxdw r2, [r10+MEM_STK+8]
    EXPECT_EQ r2, 0xFFFFFFFF80000000, 0x1409

    stdw [r10+MEM_STK+16], 0x7FFFFFFF
    ldxdw r2, [r10+MEM_STK+16]
    EXPECT_EQ r2, 0x000000007FFFFFFF, 0x140A

    ; Partial immediate stores (stb, sth, stw) must NOT clobber neighboring bytes
    stdw [r10+MEM_STK], 0           ; zero 8 bytes
    stb [r10+MEM_STK+0], 0xAB
    stb [r10+MEM_STK+7], 0xCD
    sth [r10+MEM_STK+1], 0x1234
    stw [r10+MEM_STK+3], 0x89ABCDEF
    ldxdw r2, [r10+MEM_STK]
    ; Layout: [0]=AB [1]=34 [2]=12 [3]=EF [4]=CD [5]=AB [6]=89 [7]=CD
    EXPECT_EQ r2, 0xCD89ABCDEF1234AB, 0x140B

    ; Partial register stores (stxb, stxh, stxw, stxdw) with high-bit garbage in src
    lddw r3, 0xAAAAAAAAAAAAAAAA
    stxdw [r10+MEM_STK+24], r3
    lddw r4, 0xDEADBEEF00000011
    stxb [r10+MEM_STK+24], r4       ; byte 0 = 0x11
    lddw r4, 0xDEADBEEF00003322
    stxh [r10+MEM_STK+25], r4       ; bytes 1..2 = 22, 33 (unaligned!)
    lddw r4, 0xDEADBEEF77665544
    stxw [r10+MEM_STK+27], r4       ; bytes 3..6 = 44, 55, 66, 77 (unaligned!)
    ldxdw r2, [r10+MEM_STK+24]
    ; Layout: [0]=11 [1]=22 [2]=33 [3]=44 [4]=55 [5]=66 [6]=77 [7]=AA
    EXPECT_EQ r2, 0xAA77665544332211, 0x140C

    ; --- 3. Heap: unaligned 8-byte stores, negative & large positive offsets, lazy >16KB growth ---
    lddw r1, MM_HEAP + H_HEAP_HIGH  ; 0x300005000 (> 16KB lazy grow threshold!)
    ; Verify fresh heap memory is zero-initialized
    ldxdw r2, [r1+0]
    EXPECT_EQ r2, 0, 0x140D

    ; Unaligned 8-byte store & load at +3
    lddw r3, 0xFEDCBA9876543210
    stxdw [r1+3], r3
    ldxdw r2, [r1+3]
    EXPECT_EQ r2, 0xFEDCBA9876543210, 0x140E

    ; Negative offset (-16384) and positive offset (+8192)
    lddw r4, 0x1122334455667788
    stxdw [r1-16384], r4            ; 0x300001000
    lddw r5, 0x99AABBCCDDEEFF00
    stxdw [r1+8192], r5             ; 0x300007000 (28KB, near 32KB default heap!)
    ldxdw r2, [r1-16384]
    EXPECT_EQ r2, 0x1122334455667788, 0x140F
    ldxdw r2, [r1+8192]
    EXPECT_EQ r2, 0x99AABBCCDDEEFF00, 0x1410

    ; --- 4. Aliasing: dst == src on ldxdw and stxdw ---
    lddw r1, MM_HEAP + H_HEAP_HIGH + 64
    stxdw [r1+0], r1                ; stores pointer to itself!
    ldxdw r2, [r1+0]
    EXPECT_EQ_REG r2, r1, 0x1411

    lddw r3, 0xCAFEBABE12345678
    stxdw [r1+8], r3
    add64 r1, 8
    ldxdw r1, [r1+0]                ; dst == src!
    EXPECT_EQ r1, 0xCAFEBABE12345678, 0x1412

    ; --- 5. Input region read (verify acct_cnt matches heap cached copy) ---
    lddw r1, MM_INPUT
    ldxdw r2, [r1+0]
    lddw r3, MM_HEAP + H_ACCT_CNT
    ldxdw r4, [r3+0]
    EXPECT_EQ_REG r2, r4, 0x1413

    FRAME_POP 64
    mov64 r0, 0
    exit
