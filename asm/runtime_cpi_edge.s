; ============================================================================
; runtime_cpi_edge.s — Deep CPI edge cases & privilege/limit fault tests
;
; Commands:
;   CMD_CPI_EDGE (0x27, sub 0..17):
;     sub 0:  PDA-signed CPI to System Program (Transfer + Allocate + Assign) + sync
;     sub 1/2: Caller/callee pre- & post-CPI lamports + data writeback sync
;     sub 3/4: Duplicate writable accounts across CPI
;     sub 5:  Cumulative realloc across nested CPI (10240 OK / 10241 InvalidRealloc)
;     sub 6/7: Indirect reentrancy A -> B -> A (ReentrancyNotAllowed)
;     sub 8:  Callee closes acct[0] + optional post-close direct-map write trap
;     sub 9:  Callee shrinks acct[0] (64B->16B) + post-shrink direct-map read trap
;     sub 10/11: Duplicate CPI metas with mixed privileges (RO + RW -> merged RW)
;     sub 12: Inner CPI sibling inspection driver (NOOP + CMD_SYSCALL_NEG(9))
;     sub 13: PDA-signed bpf_loader_upgradeable Buffer SetAuthority + Close
;     sub 14: PDA-signed bpf_loader_upgradeable Program Close (commit / call / revert)
;     sub 15: Trampoline self-undeploy while executing: A -> CPI(B) -> CPI(Close(B))
;     sub 16: PDA-signed bpf_loader_upgradeable Program Upgrade (commit / call / close)
;     sub 17: Sequential CPI fan-out to self (64-instruction trace limit testing)
;
;   CMD_CPI_FAULT (0x28, sub 0..18):
;     sub 0..2, 11: PrivilegeEscalation (unauth signer, wrong PDA, RO->RW, exec writable)
;     sub 3/4:  TooManySigners (17) / MaxSeedLengthExceeded (17 seeds)
;     sub 5/18: ProgramNotSupported (bpf_loader / bpf_loader_upgradeable::InitializeBuffer)
;     sub 6:    InstructionDataTooLarge (10241B)
;     sub 7..10: Rust CPI spoofed / input-region pointer faults (InvalidPointer)
;     sub 12/13: >255 instruction accounts / >255 account infos
;     sub 14:   MissingAccount (missing callee program account)
;     sub 15/16: Seed >32B / on-curve PDA signer (BadSeeds)
;     sub 17:   Lying SolAccountInfo.data_len (InvalidRealloc)
; ============================================================================

.rodata
ro_ce_seed_sys:
    .ascii "cpisys"
ro_ce_seed_wrong:
    .ascii "wrong"
ro_ce_seed_lv3:
    .ascii "cpilv3"

.text

; Helper: fill SolAccountInfo (56B) at r1 from acct header ptr in r2,
;         with is_signer=r3, is_writable=r4, executable=r5. Clobbers r9.
ce_fill_acct_info:
    mov64 r9, r2
    add64 r9, ACC_PUBKEY
    stxdw [r1+0], r9                ; key
    mov64 r9, r2
    add64 r9, ACC_LAMPORTS
    stxdw [r1+8], r9                ; lamports
    ldxdw r9, [r2+ACC_DATA_LEN]
    stxdw [r1+16], r9               ; data_len
    mov64 r9, r2
    add64 r9, ACC_DATA
    stxdw [r1+24], r9               ; data
    mov64 r9, r2
    add64 r9, ACC_OWNER
    stxdw [r1+32], r9               ; owner
    stdw  [r1+40], 0                ; rent_epoch
    stxb  [r1+48], r3               ; is_signer
    stxb  [r1+49], r4               ; is_writable
    stxb  [r1+50], r5               ; executable
    stb   [r1+51], 0
    sth   [r1+52], 0
    sth   [r1+54], 0
    exit

; Helper: fill SolAccountMeta (16B) at r1 from acct header ptr in r2,
;         with is_writable=r3, is_signer=r4. Clobbers r9.
ce_fill_acct_meta:
    mov64 r9, r2
    add64 r9, ACC_PUBKEY
    stxdw [r1+0], r9                ; pubkey
    stxb  [r1+8], r3                ; is_writable
    stxb  [r1+9], r4                ; is_signer
    sth   [r1+10], 0
    stw   [r1+12], 0
    exit

; ============================================================================
; CMD_CPI_EDGE (0x27)
; ============================================================================
cmd_cpi_edge:
    FRAME_PUSH 64
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jge   r2, 2, ce_has_sub
    RET_ERR 0x2701
ce_has_sub:
    lddw  r8, MM_HEAP + H_SCRATCH   ; r8 = scratch heap base
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r3, [r1+1]

    jeq r3, 0, ce_s0_sys_pda
    jeq r3, 1, ce_s1_sync_caller
    jeq r3, 2, ce_s2_sync_callee
    jeq r3, 3, ce_s3_dup_caller
    jeq r3, 4, ce_s4_dup_callee
    jeq r3, 5, ce_s5_cumul_realloc
    jeq r3, 6, ce_s6_reenter_a
    jeq r3, 7, ce_s7_reenter_b
    jeq r3, 8, ce_s8_callee_close
    jeq r3, 9, ce_s9_callee_shrink
    jeq r3, 10, ce_s10_mixed_dup_caller
    jeq r3, 11, ce_s11_mixed_dup_callee
    jeq r3, 12, ce_s12_inner_sibling_driver
    jeq r3, 13, ce_s13_loader_v3_cpi
    jeq r3, 14, ce_s14_close_prog_cpi
    jeq r3, 15, ce_s15_trampoline_self_close
    jeq r3, 16, ce_s16_upgrade_prog_cpi
    jeq r3, 17, ce_s17_cpi_fanout
    jeq r3, 18, ce_s18_owner_change_cpi
    RET_ERR 0x27FF

; ----------------------------------------------------------------------------
; sub 0: PDA-signed CPI to System Program: Transfer + Allocate + Assign
;   acct[0]: PDA (writable, funded, 0B, System-owned)
;   acct[1]: recipient (writable, System-owned)
;   acct[2]: System Program (1111...1111)
; ----------------------------------------------------------------------------
ce_s0_sys_pda:
    LOAD_ACCT_PTR r6, 0             ; r6 = PDA acct header
    LOAD_ACCT_PTR r7, 1             ; r7 = recipient acct header

    ; Save initial lamports on stack/heap: [r8+0x300] = pda_pre, [r8+0x308] = rec_pre
    ldxdw r1, [r6+ACC_LAMPORTS]
    stxdw [r8+0x300], r1
    ldxdw r1, [r7+ACC_LAMPORTS]
    stxdw [r8+0x308], r1

    ; Find PDA bump for seed "cpisys"
    lddw  r1, ro_ce_seed_sys
    stxdw [r8+0x000], r1
    stdw  [r8+0x008], 6
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r8
    add64 r4, 0x040                 ; pda_out (32B)
    mov64 r5, r8
    add64 r5, 0x060                 ; bump_out (1B)
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x2710

    ; Build signer_seeds[1] -> 2 slices: ["cpisys", &bump]
    mov64 r1, r8
    add64 r1, 0x060
    stxdw [r8+0x010], r1
    stdw  [r8+0x018], 1
    stxdw [r8+0x020], r8            ; outer signer[0].ptr = r8+0x000
    stdw  [r8+0x028], 2             ; outer signer[0].len = 2

    ; --- CPI #1: System Program Transfer(500_000) from PDA -> recipient ---
    ; Metas at r8+0x100 (2 * 16B)
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1                     ; writable
    mov64 r4, 1                     ; signer (PDA!)
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x110
    mov64 r2, r7
    mov64 r3, 1                     ; writable
    mov64 r4, 0                     ; not signer
    call  ce_fill_acct_meta

    ; Infos at r8+0x180 (2 * 56B)
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0                     ; not signer at caller entry
    mov64 r4, 1                     ; writable
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1B8                 ; 0x180 + 56
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    ; Transfer ix data at r8+0x240: u32(2) + u64(500_000)
    stw   [r8+0x240], 2
    lddw  r1, 500000
    stxdw [r8+0x244], r1

    ; SolInstruction at r8+0x080
    LOAD_ACCT_PTR r1, 2
    add64 r1, ACC_PUBKEY            ; System Program pubkey
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1            ; metas
    stdw  [r8+0x090], 2             ; account_len = 2
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1            ; data
    stdw  [r8+0x0A0], 12            ; data_len = 12

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 2
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2711

    ; Verify lamports writeback sync on BOTH accounts!
    ldxdw r1, [r6+ACC_LAMPORTS]
    ldxdw r2, [r8+0x300]
    add64 r2, -500000
    EXPECT_EQ_REG r1, r2, 0x2712
    ldxdw r1, [r7+ACC_LAMPORTS]
    ldxdw r2, [r8+0x308]
    add64 r2, 500000
    EXPECT_EQ_REG r1, r2, 0x2713

    ; --- CPI #2: System Program Allocate(64) on PDA ---
    ; Refresh SolAccountInfo[0] (just PDA)
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    ; Allocate ix data at r8+0x240: u32(8) + u64(64)
    stw   [r8+0x240], 8
    stdw  [r8+0x244], 64
    stdw  [r8+0x090], 1             ; account_len = 1
    stdw  [r8+0x0A0], 12            ; data_len = 12

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2714

    ; Verify data_len synced to 64!
    ldxdw r1, [r6+ACC_DATA_LEN]
    EXPECT_EQ r1, 64, 0x2715

    ; --- CPI #3: System Program Assign(self_prog_id) on PDA ---
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    ; Assign ix data at r8+0x240: u32(1) + 32B self_prog_id (36B)
    stw   [r8+0x240], 1
    mov64 r1, r8
    add64 r1, 0x244
    lddw  r2, MM_HEAP + H_PROG_ID
    ldxdw r2, [r2+0]
    mov64 r3, 32
    syscall sol_memcpy_
    stdw  [r8+0x090], 1
    stdw  [r8+0x0A0], 36

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2716

    ; Verify owner writeback synced to self_prog_id!
    mov64 r1, r6
    add64 r1, ACC_OWNER
    lddw  r2, MM_HEAP + H_PROG_ID
    ldxdw r2, [r2+0]
    mov64 r3, 32
    mov64 r4, r8
    add64 r4, 0x310
    syscall sol_memcmp_
    ldxw  r1, [r8+0x310]
    EXPECT_EQ r1, 0, 0x2717

    ; Now that caller owns PDA & it has 64B data, write 0xCAFEBABE into PDA data[0..4]!
    lddw  r1, 0xCAFEBABE
    stxw  [r6+ACC_DATA], r1
    ja    ce_ok

; ----------------------------------------------------------------------------
; sub 1: Caller mutates lamports & data BEFORE CPI, callee (sub 2) verifies & mutates
;   acct[0]: writable self-owned (32B)
;   acct[1]: writable self-owned (32B)
;   acct[2]: self program
; ----------------------------------------------------------------------------
ce_s1_sync_caller:
    LOAD_ACCT_PTR r6, 0
    LOAD_ACCT_PTR r7, 1

    ; Save orig lamports
    ldxdw r1, [r6+ACC_LAMPORTS]
    stxdw [r8+0x300], r1
    ldxdw r2, [r7+ACC_LAMPORTS]
    stxdw [r8+0x308], r2

    ; Pre-CPI mutation: transfer 1000 lamports acct[0] -> acct[1], set data[0] = 0x77
    add64 r1, -1000
    stxdw [r6+ACC_LAMPORTS], r1
    add64 r2, 1000
    stxdw [r7+ACC_LAMPORTS], r2
    stb   [r6+ACC_DATA], 0x77

    ; Build CPI to self with [CMD_CPI_EDGE, 2] passing [acct[0], acct[1]]
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x110
    mov64 r2, r7
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta

    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1B8
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    stb   [r8+0x240], CMD_CPI_EDGE
    stb   [r8+0x241], 2

    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 2
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 2

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 2
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2720

    ; Verify post-CPI lamports (total -3000 / +3000) and data[1] == 0x88
    ldxdw r1, [r6+ACC_LAMPORTS]
    ldxdw r2, [r8+0x300]
    add64 r2, -3000
    EXPECT_EQ_REG r1, r2, 0x2721
    ldxdw r1, [r7+ACC_LAMPORTS]
    ldxdw r2, [r8+0x308]
    add64 r2, 3000
    EXPECT_EQ_REG r1, r2, 0x2722
    ldxb  r1, [r6+ACC_DATA+1]
    EXPECT_EQ r1, 0x88, 0x2723
    ja    ce_ok

; sub 2: Callee for sub 1
ce_s2_sync_callee:
    LOAD_ACCT_PTR r6, 0
    LOAD_ACCT_PTR r7, 1
    ldxb  r1, [r6+ACC_DATA]
    EXPECT_EQ r1, 0x77, 0x2724
    ldxdw r1, [r6+ACC_LAMPORTS]
    add64 r1, -2000
    stxdw [r6+ACC_LAMPORTS], r1
    ldxdw r2, [r7+ACC_LAMPORTS]
    add64 r2, 2000
    stxdw [r7+ACC_LAMPORTS], r2
    stb   [r6+ACC_DATA+1], 0x88
    ja    ce_ok

; ----------------------------------------------------------------------------
; sub 3: Duplicate writable accounts passed across CPI
;   acct[0]: writable self-owned (32B)
;   acct[1]: self program
; ----------------------------------------------------------------------------
ce_s3_dup_caller:
    LOAD_ACCT_PTR r6, 0
    ; Two metas pointing to the SAME acct[0]!
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x110
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta

    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    stb   [r8+0x240], CMD_CPI_EDGE
    stb   [r8+0x241], 4

    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 2
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 2

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1                     ; 1 account_info matching both metas!
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2730

    ldxb  r1, [r6+ACC_DATA+7]
    EXPECT_EQ r1, 0x55, 0x2731
    ja    ce_ok

; sub 4: Callee for sub 3 (verifies acct[1] is duplicate of acct[0])
ce_s4_dup_callee:
    LOAD_ACCT_PTR r6, 0
    lddw  r1, MM_HEAP + H_ACCT_DUP
    ldxb  r2, [r1+1]                ; dup index for acct[1] must be 0!
    EXPECT_EQ r2, 0, 0x2732
    stb   [r6+ACC_DATA+7], 0x55
    ja    ce_ok

; ----------------------------------------------------------------------------
; sub 5: Cumulative realloc across nested CPI: [0x27, 5, callee_grow:u16_le]
;   acct[0]: writable self-owned (orig_dlen == 32)
;   acct[1]: self program
;   Caller grows acct[0] by +6000 (to 6032), then CPIs CMD_ACCT_REALLOC to
;   6032 + callee_grow with fill 0xB2.
; ----------------------------------------------------------------------------
ce_s5_cumul_realloc:
    LOAD_ACCT_PTR r6, 0
    ldxdw r1, [r6+ACC_DATA_LEN]
    EXPECT_EQ r1, 32, 0x2740

    ; Read callee_grow (u16_le) from instr_data[2..4]
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxh  r7, [r1+2]                ; r7 = callee_grow

    ; Caller grows acct[0] by +6000 -> 6032 and writes marker at [6031]
    stdw  [r6+ACC_DATA_LEN], 6032
    mov64 r1, r6
    add64 r1, ACC_DATA
    stb   [r1+6031], 0xA1

    ; Prepare CPI to self: [CMD_ACCT_REALLOC, (6032 + callee_grow):u64_le, 0xB2]
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    stb   [r8+0x240], CMD_ACCT_REALLOC
    mov64 r1, r7
    add64 r1, 6032
    stxdw [r8+0x241], r1            ; target new_len
    stb   [r8+0x249], 0xB2

    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 10

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2741

    ; Verify synced length & bytes (only reached when 6000 + callee_grow <= 10240)
    ldxdw r1, [r6+ACC_DATA_LEN]
    mov64 r2, r7
    add64 r2, 6032
    EXPECT_EQ_REG r1, r2, 0x2742
    mov64 r1, r6
    add64 r1, ACC_DATA
    ldxb  r2, [r1+6031]
    EXPECT_EQ r2, 0xA1, 0x2743
    add64 r1, r7
    ldxb  r2, [r1+6031]
    EXPECT_EQ r2, 0xB2, 0x2744

ce_ok:
    mov64 r0, 0
    FRAME_POP 64
    exit

; ----------------------------------------------------------------------------
; sub 6 & 7: Indirect reentrancy A -> B -> A -> ReentrancyNotAllowed!
;   sub 6 (prog A): acct[0] = prog B, acct[1] = prog A -> CPI B([0x27, 7], [prog A])
;   sub 7 (prog B): acct[0] = prog A -> CPI A([CMD_NOOP], [])
; ----------------------------------------------------------------------------
ce_s6_reenter_a:
    LOAD_ACCT_PTR r6, 0             ; prog B
    LOAD_ACCT_PTR r7, 1             ; prog A
    ; Pass prog A as readonly account meta to prog B
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 1                     ; executable
    call  ce_fill_acct_info

    stb   [r8+0x240], CMD_CPI_EDGE
    stb   [r8+0x241], 7

    mov64 r1, r6
    add64 r1, ACC_PUBKEY            ; target = prog B
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 2

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2750

ce_s7_reenter_b:
    LOAD_ACCT_PTR r6, 0             ; prog A
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r6
    add64 r1, ACC_PUBKEY            ; target = prog A (indirect reentrancy!)
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2751

; ----------------------------------------------------------------------------
; sub 8: Callee closes acct[0] (lamports->acct[1], len->0, owner->System) across CPI
;   [0x27, 8, fault_after:u8]
;   acct[0]: writable self-owned (32B), acct[1]: writable recip, acct[2]: self prog
;   If fault_after==0: verify caller sees lamports==0, owner==System, info.data_len==0.
;   If fault_after==1: also attempt VM store to acct[0].data[0] -> ExternalAccountDataModified!
; ----------------------------------------------------------------------------
ce_s8_callee_close:
    LOAD_ACCT_PTR r6, 0             ; close_acc
    LOAD_ACCT_PTR r7, 1             ; recip_acc

    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x110
    mov64 r2, r7
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta

    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1B8
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    stb   [r8+0x240], CMD_ACCT_CLOSE
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 2
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 2
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2760

    ; Verify caller sees lamports==0, SolAccountInfo.data_len==0, owner==System(0)
    ldxdw r1, [r6+ACC_LAMPORTS]
    EXPECT_EQ r1, 0, 0x2761
    ldxdw r1, [r8+0x190]            ; SolAccountInfo[0].data_len updated by CPI writeback!
    EXPECT_EQ r1, 0, 0x2762
    ldxdw r1, [r6+ACC_OWNER+0]
    EXPECT_EQ r1, 0, 0x2763
    ldxdw r1, [r6+ACC_OWNER+24]
    EXPECT_EQ r1, 0, 0x2764

    ; Check fault_after flag (instr_data[2])
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jlt   r2, 3, ce_ok
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r2, [r1+2]
    jeq   r2, 0, ce_ok
    ; Direct VM write to closed/reassigned acct[0] -> must fault ExternalAccountDataModified!
    stb   [r6+ACC_DATA], 0xFF
    RET_ERR 0x2765

; ----------------------------------------------------------------------------
; sub 9: Callee shrinks acct[0] (64B -> 16B) across CPI; caller reads byte 15 OK,
;        then reads byte 16 -> InvalidRealloc (proves direct-mapping region shrank!)
;   acct[0]: writable self-owned (64B), acct[1]: self prog
; ----------------------------------------------------------------------------
ce_s9_callee_shrink:
    LOAD_ACCT_PTR r6, 0
    ldxdw r1, [r6+ACC_DATA_LEN]
    EXPECT_EQ r1, 64, 0x2768
    stb   [r6+ACC_DATA+15], 0x4D

    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    ; Call CMD_ACCT_REALLOC(16)
    stb   [r8+0x240], CMD_ACCT_REALLOC
    stdw  [r8+0x241], 16
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 9

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2769

    ldxdw r1, [r8+0x190]            ; SolAccountInfo[0].data_len must now be 16!
    EXPECT_EQ r1, 16, 0x276A
    ldxb  r1, [r6+ACC_DATA+15]
    EXPECT_EQ r1, 0x4D, 0x276B
    ; Reading byte 16 (past shrunken direct-mapping region) MUST fault InvalidRealloc!
    ldxb  r0, [r6+ACC_DATA+16]
    RET_ERR 0x276C

; ----------------------------------------------------------------------------
; sub 10 & 11: Duplicate CPI metas with mixed privileges (meta0 RO, meta1 RW)
;   acct[0]: writable self-owned (32B), acct[1]: self prog
; ----------------------------------------------------------------------------
ce_s10_mixed_dup_caller:
    LOAD_ACCT_PTR r6, 0
    ; Meta 0: is_writable = 0 (RO)
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 0
    call  ce_fill_acct_meta
    ; Meta 1: same pubkey, is_writable = 1 (RW) -> merged writable!
    mov64 r1, r8
    add64 r1, 0x110
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta

    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    stb   [r8+0x240], CMD_CPI_EDGE
    stb   [r8+0x241], 11
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 2
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 2

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2770
    ldxb  r1, [r6+ACC_DATA+3]
    EXPECT_EQ r1, 0x99, 0x2771
    ja    ce_ok

ce_s11_mixed_dup_callee:
    LOAD_ACCT_PTR r6, 0
    ldxb  r1, [r6+ACC_IS_WRITABLE]
    EXPECT_EQ r1, 1, 0x2772         ; merged privilege: writable!
    lddw  r1, MM_HEAP + H_ACCT_DUP
    ldxb  r2, [r1+1]
    EXPECT_EQ r2, 0, 0x2773
    stb   [r6+ACC_DATA+3], 0x99
    ja    ce_ok

; ----------------------------------------------------------------------------
; sub 12: Inner CPI sibling driver (CPI #1 = CMD_NOOP with 1 RO account, CPI #2 = CMD_SYSCALL_NEG(9))
;   acct[0]: self program
; ----------------------------------------------------------------------------
ce_s12_inner_sibling_driver:
    LOAD_ACCT_PTR r6, 0             ; self program account
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 1                     ; executable = 1
    call  ce_fill_acct_info

    ; CPI #1: CMD_NOOP with 1 account ([self prog RO])
    stb   [r8+0x240], CMD_NOOP
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2780

    ; CPI #2: CMD_SYSCALL_NEG(9) inspects CPI #1 (data_len=1, accounts_len=1)
    stb   [r8+0x240], CMD_SYSCALL_NEG
    stb   [r8+0x241], 9
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    stdw  [r8+0x0A0], 2
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2781
    ja    ce_ok

; ----------------------------------------------------------------------------
; sub 13: PDA-signed CPI into bpf_loader_upgradeable::SetAuthority (4) & Close (5)!
;   acct[0]: initialized Buffer owned by bpf_loader_upgradeable, authority = PDA("cpilv3") (W)
;   acct[1]: PDA("cpilv3") (RO)
;   acct[2]: recipient (W)
;   acct[3]: bpf_loader_upgradeable (RO)
; ----------------------------------------------------------------------------
ce_s13_loader_v3_cpi:
    LOAD_ACCT_PTR r6, 0             ; buffer
    LOAD_ACCT_PTR r7, 1             ; PDA authority

    ; Find PDA bump for "cpilv3"
    lddw  r1, ro_ce_seed_lv3
    stxdw [r8+0x000], r1
    stdw  [r8+0x008], 6
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r8
    add64 r4, 0x040
    mov64 r5, r8
    add64 r5, 0x060
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x2788
    mov64 r1, r8
    add64 r1, 0x060
    stxdw [r8+0x010], r1
    stdw  [r8+0x018], 1
    stxdw [r8+0x020], r8
    stdw  [r8+0x028], 2

    ; --- A. PDA-signed SetAuthority (4): [buffer(W), pda(S), pda(RO)] ---
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x110
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 1                     ; present authority = PDA signer
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x120
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 0                     ; new authority = PDA
    call  ce_fill_acct_meta

    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1B8
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info

    stw   [r8+0x240], 4             ; UpgradeableLoaderInstruction::SetAuthority
    LOAD_ACCT_PTR r1, 3
    add64 r1, ACC_PUBKEY            ; bpf_loader_upgradeable
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 3
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 4

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 2
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2789

    ; --- B. PDA-signed Close (5): [buffer(W), recipient(W), pda(S)] ---
    LOAD_ACCT_PTR r1, 2             ; recipient
    mov64 r2, r1
    mov64 r1, r8
    add64 r1, 0x110                 ; meta[1] = recipient(W)
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x120                 ; meta[2] = pda(S)
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 1
    call  ce_fill_acct_meta

    mov64 r1, r8
    add64 r1, 0x1F0                 ; info[2] = recipient(W)
    LOAD_ACCT_PTR r2, 2
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    stw   [r8+0x240], 5             ; UpgradeableLoaderInstruction::Close
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 3
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x278A

    ; Buffer must now be drained to 0 lamports!
    ldxdw r1, [r6+ACC_LAMPORTS]
    EXPECT_EQ r1, 0, 0x278B
    ja    ce_ok

; ----------------------------------------------------------------------------
; sub 14: Undeploy (Close) a Loader v3 Program via PDA-signed CPI!
;   [0x27, 14, mode:u8]
;     mode 0: Close target_prog and return 0 (used for self-undeploy B -> Close(B)!)
;     mode 1: Close target_prog then immediately CPI target_prog (CMD_NOOP) -> tombstone fail!
;     mode 2: Close target_prog then revert (RET_ERR 0x2799) -> program-cache rollback check!
;   acct[0]: target_progdata (W), authority = PDA("cpilv3", current_prog)
;   acct[1]: recipient (W)
;   acct[2]: pda("cpilv3", current_prog) (RO)
;   acct[3]: target_prog (W, executable!)
;   acct[4]: bpf_loader_upgradeable (RO)
; ----------------------------------------------------------------------------
ce_s14_close_prog_cpi:
    LOAD_ACCT_PTR r6, 0             ; target_progdata
    LOAD_ACCT_PTR r7, 3             ; target_prog

    ; Derive PDA bump for "cpilv3" under current program
    lddw  r1, ro_ce_seed_lv3
    stxdw [r8+0x000], r1
    stdw  [r8+0x008], 6
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r8
    add64 r4, 0x040
    mov64 r5, r8
    add64 r5, 0x060
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x2790
    mov64 r1, r8
    add64 r1, 0x060
    stxdw [r8+0x010], r1
    stdw  [r8+0x018], 1
    stxdw [r8+0x020], r8
    stdw  [r8+0x028], 2

    ; Metas[4] @ r8+0x100: [progdata(W), recipient(W), pda(S), target_prog(W)]
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x110
    LOAD_ACCT_PTR r2, 1             ; recipient
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x120
    LOAD_ACCT_PTR r2, 2             ; pda
    mov64 r3, 0
    mov64 r4, 1                     ; PDA signer!
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x130
    mov64 r2, r7                    ; target_prog
    mov64 r3, 1                     ; writable!
    mov64 r4, 0
    call  ce_fill_acct_meta

    ; Infos[4] @ r8+0x180 (each 56B = 0x38: 0x180, 0x1B8, 0x1F0, 0x228)
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1B8
    LOAD_ACCT_PTR r2, 1
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1F0
    LOAD_ACCT_PTR r2, 2
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x228
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 1                     ; executable = 1!
    call  ce_fill_acct_info

    ; Close instruction data @ r8+0x280: [5u32_le]
    stw   [r8+0x280], 5
    LOAD_ACCT_PTR r1, 4
    add64 r1, ACC_PUBKEY            ; bpf_loader_upgradeable
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 4
    mov64 r1, r8
    add64 r1, 0x280
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 4

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 4
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2791

    ; Verify target_progdata drained to 0 lamports!
    ldxdw r1, [r6+ACC_LAMPORTS]
    EXPECT_EQ r1, 0, 0x2792

    ; Read mode = instr_data[2]
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jlt   r2, 3, ce_ok
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r3, [r1+2]
    jeq   r3, 0, ce_ok
    jeq   r3, 2, ce_s14_revert

    ; mode 1: immediately CPI the just-closed target_prog -> must hit Closed tombstone!
    stb   [r8+0x280], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x280
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2793

ce_s14_revert:
    RET_ERR 0x2799

; ----------------------------------------------------------------------------
; sub 15: Trampoline A -> CPI(B, [0x27, 14, inner_mode]) (SELF-UNDEPLOY while executing!)
;   [0x27, 15, inner_mode:u8, call_after:u8]
;   acct[0]: B_progdata (W), authority = PDA("cpilv3", B)
;   acct[1]: recipient (W)
;   acct[2]: pda("cpilv3", B) (RO)
;   acct[3]: B_prog (W, executable!)
;   acct[4]: bpf_loader_upgradeable (RO)
; ----------------------------------------------------------------------------
ce_s15_trampoline_self_close:
    LOAD_ACCT_PTR r6, 0             ; B_progdata
    LOAD_ACCT_PTR r7, 3             ; B_prog

    ; Metas[5] @ r8+0x100: [B_progdata(W), recipient(W), pda_B(RO), B_prog(W), loader_v3(RO)]
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x110
    LOAD_ACCT_PTR r2, 1
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x120
    LOAD_ACCT_PTR r2, 2
    mov64 r3, 0
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x130
    mov64 r2, r7
    mov64 r3, 1                     ; B_prog WRITABLE!
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x140
    LOAD_ACCT_PTR r2, 4
    mov64 r3, 0
    mov64 r4, 0
    call  ce_fill_acct_meta

    ; Infos[5] @ r8+0x180 (0x180, 0x1B8, 0x1F0, 0x228, 0x260)
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1B8
    LOAD_ACCT_PTR r2, 1
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1F0
    LOAD_ACCT_PTR r2, 2
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x228
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 1                     ; executable = 1
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x260
    LOAD_ACCT_PTR r2, 4
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 1                     ; executable = 1
    call  ce_fill_acct_info

    ; Callee ix data @ r8+0x2A0: [CMD_CPI_EDGE, 14, inner_mode]
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r2, [r1+2]                ; inner_mode
    stb   [r8+0x2A0], CMD_CPI_EDGE
    stb   [r8+0x2A1], 14
    stxb  [r8+0x2A2], r2

    mov64 r1, r7
    add64 r1, ACC_PUBKEY            ; target = B_prog
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 5
    mov64 r1, r8
    add64 r1, 0x2A0
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 3

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 5
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x2794

    ; B has now self-closed while executing and returned cleanly to A!
    ldxdw r1, [r6+ACC_LAMPORTS]
    EXPECT_EQ r1, 0, 0x2795

    ; Check call_after = instr_data[3]
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jlt   r2, 4, ce_ok
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r2, [r1+3]
    jeq   r2, 0, ce_ok

    ; Immediately CPI B again after B self-closed -> must hit Closed tombstone!
    stb   [r8+0x2A0], CMD_NOOP
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2796

; ----------------------------------------------------------------------------
; sub 16: Upgrade a Loader v3 Program via PDA-signed CPI!
;   [0x27, 16, mode:u8]
;     mode 0: Upgrade target_prog and exit 0
;     mode 1: Upgrade target_prog, then immediately CPI target_prog (CMD_NOOP) -> DelayVisibility fail!
;     mode 2: Upgrade target_prog, then immediately CPI Close(target_prog) -> InvalidArgument (same block)!
;   acct[0]: target_progdata (W)
;   acct[1]: target_prog (W, executable!)
;   acct[2]: buffer (W, authority = PDA("cpilv3", current_prog))
;   acct[3]: spill/recipient (W)
;   acct[4]: Rent sysvar (RO)
;   acct[5]: Clock sysvar (RO)
;   acct[6]: pda("cpilv3", current_prog) (RO)
;   acct[7]: bpf_loader_upgradeable (RO)
; ----------------------------------------------------------------------------
ce_s16_upgrade_prog_cpi:
    LOAD_ACCT_PTR r6, 0             ; target_progdata
    LOAD_ACCT_PTR r7, 1             ; target_prog

    ; Derive PDA bump for "cpilv3"
    lddw  r1, ro_ce_seed_lv3
    stxdw [r8+0x000], r1
    stdw  [r8+0x008], 6
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r8
    add64 r4, 0x040
    mov64 r5, r8
    add64 r5, 0x060
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x279A
    mov64 r1, r8
    add64 r1, 0x060
    stxdw [r8+0x010], r1
    stdw  [r8+0x018], 1
    stxdw [r8+0x020], r8
    stdw  [r8+0x028], 2

    ; Metas[7] @ r8+0x100: [progdata(W), prog(W), buf(W), spill(W), rent(RO), clock(RO), pda(S)]
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x110
    mov64 r2, r7
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x120
    LOAD_ACCT_PTR r2, 2             ; buffer
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x130
    LOAD_ACCT_PTR r2, 3             ; spill
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x140
    LOAD_ACCT_PTR r2, 4             ; rent
    mov64 r3, 0
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x150
    LOAD_ACCT_PTR r2, 5             ; clock
    mov64 r3, 0
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x160
    LOAD_ACCT_PTR r2, 6             ; pda
    mov64 r3, 0
    mov64 r4, 1                     ; PDA signer!
    call  ce_fill_acct_meta

    ; Infos[7] @ r8+0x180 (7 * 56 = 392B = 0x188 -> ends at 0x308)
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1B8
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 1                     ; executable = 1
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x1F0
    LOAD_ACCT_PTR r2, 2
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x228
    LOAD_ACCT_PTR r2, 3
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x260
    LOAD_ACCT_PTR r2, 4
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x298
    LOAD_ACCT_PTR r2, 5
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info
    mov64 r1, r8
    add64 r1, 0x2D0
    LOAD_ACCT_PTR r2, 6
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info

    ; Upgrade ix data @ r8+0x320: [3u32_le]
    stw   [r8+0x320], 3
    LOAD_ACCT_PTR r1, 7
    add64 r1, ACC_PUBKEY            ; bpf_loader_upgradeable
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 7
    mov64 r1, r8
    add64 r1, 0x320
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 4

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 7
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x279B

    ; Read mode = instr_data[2]
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jlt   r2, 3, ce_ok
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r3, [r1+2]
    jeq   r3, 0, ce_ok
    jeq   r3, 2, ce_s16_close_same_slot

    ; mode 1: immediately CPI the upgraded target_prog -> DelayVisibility fail!
    stb   [r8+0x320], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x320
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x279C

ce_s16_close_same_slot:
    ; mode 2: immediately CPI Close(target_prog) in same block -> InvalidArgument!
    ; Metas[4] @ r8+0x100: [progdata(W), spill(W), pda(S), prog(W)]
    mov64 r1, r8
    add64 r1, 0x110
    LOAD_ACCT_PTR r2, 3             ; spill/recipient
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x120
    LOAD_ACCT_PTR r2, 6             ; pda
    mov64 r3, 0
    mov64 r4, 1
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x130
    mov64 r2, r7                    ; target_prog
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta

    stw   [r8+0x320], 5             ; Close
    stdw  [r8+0x090], 4
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 7                     ; infos[0..7] already includes all 4 accounts!
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    RET_ERR 0x279D

; ----------------------------------------------------------------------------
; sub 17: Sequential CPI fan-out to self (CMD_NOOP) for instruction trace limit testing
;   [0x27, 17, count:u8]
;   acct[0]: self program (RO)
;   Performs `count` sequential zero-account CPIs to self(CMD_NOOP).
; ----------------------------------------------------------------------------
ce_s17_cpi_fanout:
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r6, [r1+2]                ; r6 = remaining CPI count

    stb   [r8+0x240], CMD_NOOP
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1            ; SolInstruction.program_id = self
    stdw  [r8+0x088], 0             ; accounts = NULL
    stdw  [r8+0x090], 0             ; accounts_len = 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1            ; data = [CMD_NOOP]
    stdw  [r8+0x0A0], 1             ; data_len = 1

ce_s17_loop:
    jeq   r6, 0, ce_ok
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x27A0
    sub64 r6, 1
    ja    ce_s17_loop

; ----------------------------------------------------------------------------
; sub 18: Caller reassigns acct[0].owner to System BEFORE CPI -> CPI syncs owner
;         & revokes caller's direct-mapping write access!
;   [0x27, 18, fault_after:u8]
;   acct[0]: writable self-owned (32B, zeroed), acct[1]: self prog
; ----------------------------------------------------------------------------
ce_s18_owner_change_cpi:
    LOAD_ACCT_PTR r6, 0
    ; Zero acct[0].data[0..32] & set acct[0].owner = System (all zeros)
    mov64 r1, r6
    add64 r1, ACC_DATA
    mov64 r2, 0
    mov64 r3, 32
    syscall sol_memset_
    mov64 r1, r6
    add64 r1, ACC_OWNER
    mov64 r2, 0
    mov64 r3, 32
    syscall sol_memset_

    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info

    stb   [r8+0x240], CMD_NOOP
    lddw  r1, MM_HEAP + H_PROG_ID
    ldxdw r1, [r1+0]
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1

    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    EXPECT_EQ r0, 0, 0x27A2

    ; If fault_after==1, writing acct[0].data[0] MUST fault ExternalAccountDataModified!
    lddw  r1, MM_HEAP + H_DATA_LEN
    ldxdw r2, [r1+0]
    jlt   r2, 3, ce_ok
    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r2, [r1+2]
    jeq   r2, 0, ce_ok
    stb   [r6+ACC_DATA], 0xEE
    RET_ERR 0x27A3

; ============================================================================
; CMD_CPI_FAULT (0x28)
;   [0x28, sub:u8 (0..18)]
;   acct[0]: target account (writable or read-only depending on sub)
;   acct[1]: callee program (self prog; bpf_loader for sub 5; loader_v3 for sub 18)
; ============================================================================
cmd_cpi_fault:
    FRAME_PUSH 64
    lddw  r8, MM_HEAP + H_SCRATCH
    LOAD_ACCT_PTR r6, 0
    LOAD_ACCT_PTR r7, 1

    lddw  r1, MM_HEAP + H_DATA_PTR
    ldxdw r1, [r1+0]
    ldxb  r3, [r1+1]

    jeq r3, 0, cf_s0_unauth_signer
    jeq r3, 1, cf_s1_wrong_pda_seeds
    jeq r3, 2, cf_s2_ro_to_rw
    jeq r3, 3, cf_s3_too_many_signers
    jeq r3, 4, cf_s4_too_many_seeds
    jeq r3, 5, cf_s5_prog_not_supported
    jeq r3, 6, cf_s6_instr_too_large
    jeq r3, 7, cf_s7_rust_spoof_lamports
    jeq r3, 8, cf_s8_rust_spoof_data
    jeq r3, 9, cf_s9_rust_lamp_box_input
    jeq r3, 10, cf_s10_rust_data_box_input
    jeq r3, 11, cf_s11_exec_writable
    jeq r3, 12, cf_s12_too_many_accts
    jeq r3, 13, cf_s13_too_many_infos
    jeq r3, 14, cf_s14_missing_prog
    jeq r3, 15, cf_s15_seed_too_long
    jeq r3, 16, cf_s16_bad_seeds_on_curve
    jeq r3, 17, cf_s17_lying_data_len
    jeq r3, 18, cf_s18_lv3_disallowed_ix
    jeq r3, 19, cf_s19_invalid_bool_meta
    jeq r3, 20, cf_s20_unknown_meta_key
    jeq r3, 21, cf_s21_unknown_callee_prog
    RET_ERR 0x28FF

; sub 0: Unauthorized signer escalation (acct[0] non-signer, marked is_signer=1, 0 seeds)
cf_s0_unauth_signer:
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 0                     ; writable = 0
    mov64 r4, 1                     ; is_signer = 1 (UNAUTHORIZED!)
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2810

; sub 1: Wrong PDA signer seeds (valid PDA for "wrong", signing unrelated acct[0])
cf_s1_wrong_pda_seeds:
    lddw  r1, ro_ce_seed_wrong
    stxdw [r8+0x000], r1
    stdw  [r8+0x008], 5
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r8
    add64 r4, 0x040
    mov64 r5, r8
    add64 r5, 0x060
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x2811
    mov64 r1, r8
    add64 r1, 0x060
    stxdw [r8+0x010], r1
    stdw  [r8+0x018], 1
    stxdw [r8+0x020], r8
    stdw  [r8+0x028], 2

    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1                     ; is_signer = 1 (acct[0] != derived PDA!)
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    RET_ERR 0x2812

; sub 2: Read-only -> writable escalation (acct[0] read-only, meta marks is_writable=1)
cf_s2_ro_to_rw:
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1                     ; is_writable = 1 (ESCALATION!)
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    call  ce_fill_acct_info
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2813

; sub 3: Too many signers (signers_seeds_len = 17 > 16)
cf_s3_too_many_signers:
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, r8
    add64 r4, 0x400                 ; valid heap ptr for 17 * 16B = 272B
    mov64 r5, 17                    ; > FD_CPI_MAX_SIGNER_CNT (16)!
    syscall sol_invoke_signed_c
    RET_ERR 0x2814

; sub 4: Too many seeds in one signer (seeds_len = 17 > 16)
cf_s4_too_many_seeds:
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    ; outer signer[0] = {ptr = r8+0x400, len = 17}
    mov64 r1, r8
    add64 r1, 0x400
    stxdw [r8+0x020], r1
    stdw  [r8+0x028], 17            ; > FD_VM_PDA_SEEDS_MAX (16)!
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    RET_ERR 0x2815

; sub 5: CPI to unauthorized program (acct[1] = bpf_loader) -> ProgramNotSupported
cf_s5_prog_not_supported:
    stb   [r8+0x240], 0
    mov64 r1, r7
    add64 r1, ACC_PUBKEY            ; bpf_loader pubkey (blocked from CPI!)
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2816

; sub 6: CPI instruction data too large (data_len = 10241 > 10240)
cf_s6_instr_too_large:
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    lddw  r1, MM_HEAP + 0x2000      ; valid heap ptr with >10241B room
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 10241         ; > MAX_CPI_INSTRUCTION_DATA_LEN (10240)!
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2817

; Helper for sub 7..10: build valid RustInstruction (80B @ r8+0x080), RustAccountMeta (34B @ r8+0x100),
; and RustAccountInfo (48B @ r8+0x180) + Rc boxes (80B @ r8+0x200) for acct[0] calling acct[1] with CMD_NOOP.
cf_setup_rust_cpi:
    ; RustAccountMeta[0] @ r8+0x100: {pubkey: [u8;32] (+0), is_signer: u8 (+32), is_writable: u8 (+33)}
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    syscall sol_memcpy_
    stb   [r8+0x120], 0             ; is_signer = 0
    stb   [r8+0x121], 1             ; is_writable = 1

    ; RustAccountInfo[0] @ r8+0x180, boxes @ r8+0x200
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, 0                     ; acct idx 0
    mov64 r3, r8
    add64 r3, 0x200
    call  fill_rust_account_info

    ; RustInstruction @ r8+0x080 (80B):
    ;   +0: accounts Vec {addr, cap, len}
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 1
    stdw  [r8+0x090], 1
    ;   +24: data Vec {addr, cap, len}
    stb   [r8+0x280], CMD_NOOP
    mov64 r1, r8
    add64 r1, 0x280
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    stdw  [r8+0x0A8], 1
    ;   +48: program_id [u8;32] (inline!)
    mov64 r1, r8
    add64 r1, 0x0B0
    mov64 r2, r7
    add64 r2, ACC_PUBKEY
    mov64 r3, 32
    syscall sol_memcpy_
    exit

; sub 7: sol_invoke_signed_rust with spoofed lamports vaddr (heap ptr != acct[0].lamports) -> InvalidPointer
cf_s7_rust_spoof_lamports:
    call  cf_setup_rust_cpi
    mov64 r1, r8
    add64 r1, 0x300                 ; heap vaddr instead of canonical input-region lamports vaddr!
    stxdw [r8+0x218], r1            ; lamports_box.payload.addr
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_rust
    RET_ERR 0x2818

; sub 8: sol_invoke_signed_rust with spoofed data vaddr (heap ptr != acct[0].data) -> InvalidPointer
cf_s8_rust_spoof_data:
    call  cf_setup_rust_cpi
    mov64 r1, r8
    add64 r1, 0x300                 ; heap vaddr instead of canonical input-region data vaddr!
    stxdw [r8+0x238], r1            ; data_box.payload.addr
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_rust
    RET_ERR 0x2819

; sub 9: sol_invoke_signed_rust with lamports_box_addr in input region -> InvalidPointer
cf_s9_rust_lamp_box_input:
    call  cf_setup_rust_cpi
    mov64 r1, r6
    add64 r1, ACC_DATA              ; vaddr >= 0x400000000!
    stxdw [r8+0x188], r1            ; RustAccountInfo.lamports_box_addr
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_rust
    RET_ERR 0x281A

; sub 10: sol_invoke_signed_rust with data_box_addr in input region -> InvalidPointer
cf_s10_rust_data_box_input:
    call  cf_setup_rust_cpi
    mov64 r1, r6
    add64 r1, ACC_DATA              ; vaddr >= 0x400000000!
    stxdw [r8+0x190], r1            ; RustAccountInfo.data_box_addr
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_rust
    RET_ERR 0x281B

; sub 11: CPI passing executable account (acct[1] = self prog) as is_writable=1 -> PrivilegeEscalation
cf_s11_exec_writable:
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r7                    ; executable program account!
    mov64 r3, 1                     ; is_writable = 1 (ILLEGAL for executable!)
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r7
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 1                     ; executable = 1
    call  ce_fill_acct_info
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x281C

; sub 12: Too many instruction accounts (accounts_len = 256 > 255) -> MaxInstructionAccountsExceeded
cf_s12_too_many_accts:
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    lddw  r1, MM_HEAP + 0x2000      ; valid heap range for 256 * 16B = 4096B
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 256           ; > MAX_CPI_INSTRUCTION_ACCOUNTS (255)!
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x281D

; sub 13: Too many account infos (account_infos_len = 256 > 255) -> MaxInstructionAccountInfosExceeded
cf_s13_too_many_infos:
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    lddw  r2, MM_HEAP + 0x2000      ; valid heap range for 256 * 56B = 14336B (< 32 KiB heap)
    mov64 r3, 256                   ; > MAX_CPI_ACCOUNT_INFOS (255)!
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x281E

; sub 14: Callee program_id missing from caller's accounts -> MissingAccount
cf_s14_missing_prog:
    mov64 r1, r8
    add64 r1, 0x300
    mov64 r2, 0x77
    mov64 r3, 32
    syscall sol_memset_             ; bogus program_id [0x77; 32]
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r8
    add64 r1, 0x300
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x281F

; sub 15: CPI signer seed len = 33 (> 32) -> MaxSeedLengthExceeded
cf_s15_seed_too_long:
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    ; inner seed[0] = {ptr = r8+0x400, len = 33}
    mov64 r1, r8
    add64 r1, 0x400
    stxdw [r8+0x000], r1
    stdw  [r8+0x008], 33            ; > MAX_SEED_LEN (32)!
    ; outer signer[0] = {ptr = r8+0x000, len = 1}
    stxdw [r8+0x020], r8
    stdw  [r8+0x028], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    RET_ERR 0x2820

; sub 16: CPI signer seeds land ON ed25519 curve -> BadSeeds!
;   Find first 1-byte prefix p where try_find_program_address([p], prog) has bump < 255;
;   then [p, bump+1] is GUARANTEED to be on-curve!
cf_s16_bad_seeds_on_curve:
    mov64 r9, 0                     ; prefix byte p = 0..255
cf_s16_loop:
    stxb  [r8+0x380], r9
    mov64 r1, r8
    add64 r1, 0x380
    stxdw [r8+0x000], r1
    stdw  [r8+0x008], 1
    mov64 r1, r8
    mov64 r2, 1
    lddw  r3, MM_HEAP + H_PROG_ID
    ldxdw r3, [r3+0]
    mov64 r4, r8
    add64 r4, 0x040                 ; pda_out
    mov64 r5, r8
    add64 r5, 0x060                 ; bump_out
    syscall sol_try_find_program_address
    EXPECT_EQ r0, 0, 0x2821
    ldxb  r1, [r8+0x060]
    jlt   r1, 255, cf_s16_found
    add64 r9, 1
    jlt   r9, 256, cf_s16_loop
    RET_ERR 0x2822
cf_s16_found:
    add64 r1, 1                     ; bump + 1 is guaranteed ON-CURVE!
    stxb  [r8+0x060], r1
    mov64 r1, r8
    add64 r1, 0x060
    stxdw [r8+0x010], r1
    stdw  [r8+0x018], 1
    stxdw [r8+0x020], r8
    stdw  [r8+0x028], 2             ; signer[0] = [p, bump+1]

    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, r8
    add64 r4, 0x020
    mov64 r5, 1
    syscall sol_invoke_signed_c
    RET_ERR 0x2823

; sub 17: Caller lies about SolAccountInfo.data_len (orig + 10241) -> InvalidRealloc!
cf_s17_lying_data_len:
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 1
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    ; Override SolAccountInfo[0].data_len (+16) to orig_dlen + 10241!
    ldxdw r1, [r8+0x190]
    add64 r1, 10241
    stxdw [r8+0x190], r1

    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2824

; sub 18: CPI into bpf_loader_upgradeable with disallowed InitializeBuffer (0) -> ProgramNotSupported!
;   acct[1] = bpf_loader_upgradeable
cf_s18_lv3_disallowed_ix:
    stw   [r8+0x240], 0             ; InitializeBuffer (NOT in CPI allowlist: only 3,4,5,7 allowed!)
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 4
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2825

; sub 19: SolAccountMeta.is_writable = 2 (non-bool!) -> InvalidArgument!
cf_s19_invalid_bool_meta:
    mov64 r1, r8
    add64 r1, 0x100
    mov64 r2, r6
    mov64 r3, 2                     ; invalid bool (neither 0 nor 1)!
    mov64 r4, 0
    call  ce_fill_acct_meta
    mov64 r1, r8
    add64 r1, 0x180
    mov64 r2, r6
    mov64 r3, 0
    mov64 r4, 1
    mov64 r5, 0
    call  ce_fill_acct_info
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 1
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2826

; sub 20: SolAccountMeta referencing unknown pubkey (not in transaction) -> MissingAccount!
cf_s20_unknown_meta_key:
    mov64 r1, r8
    add64 r1, 0x300
    mov64 r2, 0xEE
    mov64 r3, 32
    syscall sol_memset_
    mov64 r1, r8
    add64 r1, 0x300
    stxdw [r8+0x100], r1            ; meta[0].pubkey = unknown 0xEE..EE
    stb   [r8+0x108], 0
    stb   [r8+0x109], 0
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r7
    add64 r1, ACC_PUBKEY
    stxdw [r8+0x080], r1
    mov64 r1, r8
    add64 r1, 0x100
    stxdw [r8+0x088], r1
    stdw  [r8+0x090], 1
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2827

; sub 21: SolInstruction.program_id referencing unknown pubkey (not in tx) -> MissingAccount!
cf_s21_unknown_callee_prog:
    mov64 r1, r8
    add64 r1, 0x300
    mov64 r2, 0xDD
    mov64 r3, 32
    syscall sol_memset_
    stb   [r8+0x240], CMD_NOOP
    mov64 r1, r8
    add64 r1, 0x300                 ; program_id = unknown 0xDD..DD
    stxdw [r8+0x080], r1
    stdw  [r8+0x088], 0
    stdw  [r8+0x090], 0
    mov64 r1, r8
    add64 r1, 0x240
    stxdw [r8+0x098], r1
    stdw  [r8+0x0A0], 1
    mov64 r1, r8
    add64 r1, 0x080
    mov64 r2, r8
    add64 r2, 0x180
    mov64 r3, 0
    mov64 r4, 0
    mov64 r5, 0
    syscall sol_invoke_signed_c
    RET_ERR 0x2828
