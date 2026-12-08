; ============================================================================
; isa_jmp.s — Exhaustive JMP64 (all versions) & JMP32 (V3+) suite
; Error codes: 0x1501..0x15FF
;
; Covers:
;   - JA (0x05): forward, backward loop, zero-offset (ja +0)
;   - ALL 22 JMP64 opcodes (jeq/jgt/jge/jset/jne/jsgt/jsge/jlt/jle/jslt/jsle
;     x imm & reg): both TAKEN and NOT-TAKEN, sign-extended imm (-1, 0x80000000),
;     unsigned vs signed boundaries (0 vs -1, INT64_MAX vs INT64_MIN), dst==src,
;     backward conditional jump loop!
;   - ALL 22 JMP32 opcodes on V3+ (jeq32..jsle32 x imm & reg):
;     both TAKEN and NOT-TAKEN, upper-32 garbage ignored, unsigned vs signed
;     32-bit boundaries (0 vs 0xFFFFFFFF, 0x7FFFFFFF vs 0x80000000), jset32
;     ignoring upper 32 bits, dst==src, backward conditional jump loop!
; ============================================================================

; Helper macros: assert branch IS taken / IS NOT taken
.macro CHECK_TAKEN_2 op, r, rhs, err
    \op \r, \rhs, taken_ok_\@
    RET_ERR \err
taken_ok_\@:
.endm

.macro CHECK_NOT_TAKEN_2 op, r, rhs, err
    \op \r, \rhs, not_taken_bad_\@
    ja not_taken_ok_\@
not_taken_bad_\@:
    RET_ERR \err
not_taken_ok_\@:
.endm

.text
test_isa_jmp:
    ; --- JA: offset 0, forward, and backward ---
    ja +0
    mov64 r1, 1
    ja ja_fwd_ok
    RET_ERR 0x1501
ja_fwd_ok:
    ; Backward JA loop summing 1..5 = 15
    mov64 r1, 0
    mov64 r2, 5
ja_loop:
    add64 r1, r2
    add64 r2, -1
    jeq r2, 0, ja_loop_done
    ja ja_loop
ja_loop_done:
    EXPECT_EQ r1, 15, 0x1502

    ; --- JEQ imm / reg ---
    mov64 r1, -1                    ; 0xFFFFFFFFFFFFFFFF
    CHECK_TAKEN_2     jeq, r1, -1, 0x1503          ; imm sign-extended to -1!
    CHECK_NOT_TAKEN_2 jeq, r1, 0,  0x1504
    lddw r1, 0x00000000FFFFFFFF
    CHECK_NOT_TAKEN_2 jeq, r1, -1, 0x1505          ; 0x00000000FFFFFFFF != 0xFFFFFFFFFFFFFFFF
    mov64 r2, r1
    CHECK_TAKEN_2     jeq, r1, r2, 0x1506
    CHECK_TAKEN_2     jeq, r1, r1, 0x1507          ; dst == src
    add64 r2, 1
    CHECK_NOT_TAKEN_2 jeq, r1, r2, 0x1508

    ; --- JNE imm / reg ---
    mov64 r1, -1
    CHECK_NOT_TAKEN_2 jne, r1, -1, 0x1509
    CHECK_TAKEN_2     jne, r1, 0,  0x150A
    mov64 r2, -1
    CHECK_NOT_TAKEN_2 jne, r1, r2, 0x150B
    CHECK_NOT_TAKEN_2 jne, r1, r1, 0x150C
    mov64 r2, 0
    CHECK_TAKEN_2     jne, r1, r2, 0x150D

    ; --- JGT (unsigned 64-bit) imm / reg ---
    ; UINT64_MAX > 0, UINT64_MAX > -2, NOT > -1 (imm sign-ext!)
    mov64 r1, -1
    CHECK_TAKEN_2     jgt, r1, 0,  0x1510
    CHECK_TAKEN_2     jgt, r1, -2, 0x1511
    CHECK_NOT_TAKEN_2 jgt, r1, -1, 0x1512
    mov64 r1, 0
    CHECK_NOT_TAKEN_2 jgt, r1, -1, 0x1513
    lddw r1, 0x8000000000000000
    lddw r2, 0x7FFFFFFFFFFFFFFF
    CHECK_TAKEN_2     jgt, r1, r2, 0x1514
    CHECK_NOT_TAKEN_2 jgt, r2, r1, 0x1515
    CHECK_NOT_TAKEN_2 jgt, r1, r1, 0x1516

    ; --- JGE (unsigned 64-bit) imm / reg ---
    mov64 r1, -1
    CHECK_TAKEN_2     jge, r1, -1, 0x1517
    mov64 r1, -2
    CHECK_NOT_TAKEN_2 jge, r1, -1, 0x1518
    lddw r1, 0x8000000000000000
    lddw r2, 0x7FFFFFFFFFFFFFFF
    CHECK_TAKEN_2     jge, r1, r2, 0x1519
    CHECK_TAKEN_2     jge, r1, r1, 0x151A
    CHECK_NOT_TAKEN_2 jge, r2, r1, 0x151B

    ; --- JLT (unsigned 64-bit) imm / reg ---
    mov64 r1, 0
    CHECK_TAKEN_2     jlt, r1, -1, 0x151C
    mov64 r1, -1
    CHECK_NOT_TAKEN_2 jlt, r1, -1, 0x151D
    CHECK_NOT_TAKEN_2 jlt, r1, 0,  0x151E
    lddw r1, 0x7FFFFFFFFFFFFFFF
    lddw r2, 0x8000000000000000
    CHECK_TAKEN_2     jlt, r1, r2, 0x151F
    CHECK_NOT_TAKEN_2 jlt, r2, r1, 0x1520
    CHECK_NOT_TAKEN_2 jlt, r1, r1, 0x1521

    ; --- JLE (unsigned 64-bit) imm / reg ---
    mov64 r1, -1
    CHECK_TAKEN_2     jle, r1, -1, 0x1522
    CHECK_NOT_TAKEN_2 jle, r1, -2, 0x1523
    lddw r1, 0x7FFFFFFFFFFFFFFF
    lddw r2, 0x8000000000000000
    CHECK_TAKEN_2     jle, r1, r2, 0x1524
    CHECK_TAKEN_2     jle, r1, r1, 0x1525
    CHECK_NOT_TAKEN_2 jle, r2, r1, 0x1526

    ; --- JSGT (signed 64-bit) imm / reg ---
    mov64 r1, 0
    CHECK_TAKEN_2     jsgt, r1, -1, 0x1527
    mov64 r1, -1
    CHECK_NOT_TAKEN_2 jsgt, r1, 0,  0x1528
    CHECK_NOT_TAKEN_2 jsgt, r1, -1, 0x1529
    lddw r1, 0x7FFFFFFFFFFFFFFF
    lddw r2, 0x8000000000000000
    CHECK_TAKEN_2     jsgt, r1, r2, 0x152A
    CHECK_NOT_TAKEN_2 jsgt, r2, r1, 0x152B
    CHECK_NOT_TAKEN_2 jsgt, r1, r1, 0x152C

    ; --- JSGE (signed 64-bit) imm / reg ---
    mov64 r1, -1
    CHECK_TAKEN_2     jsge, r1, -1, 0x152D
    CHECK_NOT_TAKEN_2 jsge, r1, 0,  0x152E
    lddw r1, 0x7FFFFFFFFFFFFFFF
    lddw r2, 0x8000000000000000
    CHECK_TAKEN_2     jsge, r1, r2, 0x152F
    CHECK_TAKEN_2     jsge, r2, r2, 0x1530
    CHECK_NOT_TAKEN_2 jsge, r2, r1, 0x1531

    ; --- JSLT (signed 64-bit) imm / reg ---
    mov64 r1, -1
    CHECK_TAKEN_2     jslt, r1, 0,  0x1532
    CHECK_NOT_TAKEN_2 jslt, r1, -1, 0x1533
    lddw r1, 0x8000000000000000
    lddw r2, 0x7FFFFFFFFFFFFFFF
    CHECK_TAKEN_2     jslt, r1, r2, 0x1534
    CHECK_NOT_TAKEN_2 jslt, r2, r1, 0x1535
    CHECK_NOT_TAKEN_2 jslt, r1, r1, 0x1536

    ; --- JSLE (signed 64-bit) imm / reg ---
    mov64 r1, -1
    CHECK_TAKEN_2     jsle, r1, -1, 0x1537
    CHECK_TAKEN_2     jsle, r1, 0,  0x1538
    mov64 r1, 0
    CHECK_NOT_TAKEN_2 jsle, r1, -1, 0x1539
    lddw r1, 0x8000000000000000
    lddw r2, 0x7FFFFFFFFFFFFFFF
    CHECK_TAKEN_2     jsle, r1, r2, 0x153A
    CHECK_TAKEN_2     jsle, r1, r1, 0x153B
    CHECK_NOT_TAKEN_2 jsle, r2, r1, 0x153C

    ; --- JSET (64-bit bitwise AND != 0) imm / reg ---
    ; 0x80000000 sign-extends to 0xFFFFFFFF80000000 -> matches bit 63!
    lddw r1, 0x8000000000000000
    CHECK_TAKEN_2     jset, r1, 0x80000000, 0x153D
    CHECK_NOT_TAKEN_2 jset, r1, 0x7FFFFFFF, 0x153E
    lddw r2, 0x8000000000000000
    CHECK_TAKEN_2     jset, r1, r2, 0x153F
    lddw r2, 0x7FFFFFFFFFFFFFFF
    CHECK_NOT_TAKEN_2 jset, r1, r2, 0x1540
    mov64 r1, 0
    CHECK_NOT_TAKEN_2 jset, r1, r1, 0x1541

    ; Backward conditional jump loop (jne backward)
    mov64 r1, 0
    mov64 r2, 4
bwd_jmp64_loop:
    add64 r1, 10
    add64 r2, -1
    jne r2, 0, bwd_jmp64_loop
    EXPECT_EQ r1, 40, 0x1542

    ; ========================================================================
    ; JMP32 (SBPF V3+ ONLY — ALL 22 OPCODES!)
    ; Upper 32 bits MUST be completely ignored in all comparisons!
    ; ========================================================================
.if HAS_JMP32
    ; --- JEQ32 / JNE32 ---
    lddw r1, 0x1111111180000005
    lddw r2, 0x2222222280000005
    CHECK_TAKEN_2     jeq32, r1, 0x80000005, 0x1550
    CHECK_NOT_TAKEN_2 jeq32, r1, 0x80000004, 0x1551
    CHECK_TAKEN_2     jeq32, r1, r2,         0x1552
    CHECK_TAKEN_2     jeq32, r1, r1,         0x1553
    CHECK_NOT_TAKEN_2 jne32, r1, 0x80000005, 0x1554
    CHECK_TAKEN_2     jne32, r1, 0x00000005, 0x1555
    CHECK_NOT_TAKEN_2 jne32, r1, r2,         0x1556
    CHECK_NOT_TAKEN_2 jne32, r1, r1,         0x1557
    add64 r2, 1
    CHECK_NOT_TAKEN_2 jeq32, r1, r2,         0x1558
    CHECK_TAKEN_2     jne32, r1, r2,         0x1559

    ; --- JGT32 / JGE32 (unsigned 32-bit, upper 32 bits ignored!) ---
    lddw r1, 0x00000000FFFFFFFF     ; low32 = UINT32_MAX
    lddw r2, 0xFFFFFFFF00000001     ; low32 = 1 (huge upper32 must be ignored!)
    CHECK_TAKEN_2     jgt32, r1, 0,          0x155A
    CHECK_NOT_TAKEN_2 jgt32, r1, 0xFFFFFFFF, 0x155B
    CHECK_TAKEN_2     jgt32, r1, r2,         0x155C
    CHECK_NOT_TAKEN_2 jgt32, r2, r1,         0x155D
    CHECK_NOT_TAKEN_2 jgt32, r1, r1,         0x155E

    CHECK_TAKEN_2     jge32, r1, 0xFFFFFFFF, 0x155F
    CHECK_NOT_TAKEN_2 jge32, r2, 0xFFFFFFFF, 0x1560
    CHECK_TAKEN_2     jge32, r1, r2,         0x1561
    CHECK_TAKEN_2     jge32, r1, r1,         0x1562
    CHECK_NOT_TAKEN_2 jge32, r2, r1,         0x1563

    ; --- JLT32 / JLE32 (unsigned 32-bit) ---
    CHECK_TAKEN_2     jlt32, r2, 0xFFFFFFFF, 0x1564
    CHECK_NOT_TAKEN_2 jlt32, r1, 0xFFFFFFFF, 0x1565
    CHECK_TAKEN_2     jlt32, r2, r1,         0x1566
    CHECK_NOT_TAKEN_2 jlt32, r1, r2,         0x1567
    CHECK_NOT_TAKEN_2 jlt32, r2, r2,         0x1568

    CHECK_TAKEN_2     jle32, r1, 0xFFFFFFFF, 0x1569
    CHECK_NOT_TAKEN_2 jle32, r1, 1,          0x156A
    CHECK_TAKEN_2     jle32, r2, r1,         0x156B
    CHECK_TAKEN_2     jle32, r1, r1,         0x156C
    CHECK_NOT_TAKEN_2 jle32, r1, r2,         0x156D

    ; --- JSGT32 / JSGE32 (signed 32-bit, upper 32 bits ignored!) ---
    lddw r1, 0xFFFFFFFF7FFFFFFF     ; low32 = +INT32_MAX (negative as i64, positive as i32!)
    lddw r2, 0x0000000080000000     ; low32 = INT32_MIN (positive as i64, negative as i32!)
    CHECK_TAKEN_2     jsgt32, r1, -1,         0x156E
    CHECK_NOT_TAKEN_2 jsgt32, r2, -1,         0x156F
    CHECK_TAKEN_2     jsgt32, r1, r2,         0x1570
    CHECK_NOT_TAKEN_2 jsgt32, r2, r1,         0x1571
    CHECK_NOT_TAKEN_2 jsgt32, r1, r1,         0x1572

    CHECK_TAKEN_2     jsge32, r1, 0x7FFFFFFF, 0x1573
    CHECK_NOT_TAKEN_2 jsge32, r2, 0,          0x1574
    CHECK_TAKEN_2     jsge32, r1, r2,         0x1575
    CHECK_TAKEN_2     jsge32, r2, r2,         0x1576
    CHECK_NOT_TAKEN_2 jsge32, r2, r1,         0x1577

    ; --- JSLT32 / JSLE32 (signed 32-bit) ---
    CHECK_TAKEN_2     jslt32, r2, 0,          0x1578
    CHECK_NOT_TAKEN_2 jslt32, r1, 0,          0x1579
    CHECK_TAKEN_2     jslt32, r2, r1,         0x157A
    CHECK_NOT_TAKEN_2 jslt32, r1, r2,         0x157B
    CHECK_NOT_TAKEN_2 jslt32, r2, r2,         0x157C

    CHECK_TAKEN_2     jsle32, r2, 0x80000000, 0x157D
    CHECK_NOT_TAKEN_2 jsle32, r1, -1,         0x157E
    CHECK_TAKEN_2     jsle32, r2, r1,         0x157F
    CHECK_TAKEN_2     jsle32, r1, r1,         0x1580
    CHECK_NOT_TAKEN_2 jsle32, r1, r2,         0x1581

    ; --- JSET32 (ignores upper 32 bits!) ---
    lddw r1, 0xFFFFFFFF00000000
    lddw r2, 0xFFFFFFFFFFFFFFFF
    CHECK_NOT_TAKEN_2 jset32, r1, -1,         0x1582
    CHECK_NOT_TAKEN_2 jset32, r1, r2,         0x1583
    lddw r1, 0x0000000080000000
    CHECK_TAKEN_2     jset32, r1, 0x80000000, 0x1584
    CHECK_TAKEN_2     jset32, r1, r2,         0x1585

    ; Backward JMP32 loop (jne32 with dirty upper 32 bits!)
    lddw r1, 0
    lddw r2, 0xDEADBEEF00000004
bwd_jmp32_loop:
    add64 r1, 7
    add64 r2, -1
    jne32 r2, 0, bwd_jmp32_loop
    EXPECT_EQ r1, 28, 0x1586
.endif

    mov64 r0, 0
    exit
