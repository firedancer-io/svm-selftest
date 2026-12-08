# svm-selftest

Solana programs that test SVM functionality

```bash
make build
```

Advanced usage:

```bash
python3 build.py [-o OUT_DIR] [--versions 0,1,2,3]
python3 sbpf_asm.py -v 3 asm/selftest.s -o selftest_v3.so
```

## Instruction data

`instr_data[0]` specifies the command.

| Opcode | Name | Description |
| --- | --- | --- |
| `0x00` | `CMD_NOOP` | Return `0` |
| `0x01` | `CMD_ISA_ALU32` | Run 32-bit ALU suite |
| `0x02` | `CMD_ISA_ALU64` | Run 64-bit ALU suite |
| `0x03` | `CMD_ISA_PQR` | Run PQR multiply/divide/remainder suite |
| `0x04` | `CMD_ISA_ENDIAN` | Run byte-swap/endianness suite |
| `0x05` | `CMD_ISA_MEM` | Run memory load/store suite |
| `0x06` | `CMD_ISA_JMP` | Run branch and jump suite |
| `0x07` | `CMD_ISA_CALL` | Run BPF call and max call-depth (63) suite |
| `0x08` | `CMD_ISA_ALL` | Run all ISA suites (`0x01`–`0x07`) |
| `0x10` | `CMD_ACCT_WRITE` | Write bytes into account 0 and check duplicate account 1 |
| `0x11` | `CMD_ACCT_REALLOC` | Resize account 0 data |
| `0x12` | `CMD_ACCT_CLOSE` | Drain account 0 into account 1, zero data, set owner to System |
| `0x13` | `CMD_ACCT_TRANSFER` | Transfer lamports from account 0 to account 1 |
| `0x14` | `CMD_ACCT_UNBALANCED` | Add 1 lamport to account 0 (`UnbalancedInstruction`) |
| `0x15` | `CMD_ACCT_REALLOC_GROW_SHRK` | Grow account 0, write tail marker, then shrink |
| `0x16` | `CMD_ACCT_EDGE` | Direct-mapping, realloc cap, heap, rent, owner, and entrypoint ABI tests |
| `0x20` | `CMD_PDA_VERIFY` | Derive and verify account 0 PDA, return bump and pubkey |
| `0x21` | `CMD_CPI_C_SIGNED` | Invoke callee via `sol_invoke_signed_c` |
| `0x22` | `CMD_CPI_RUST_SIGNED` | Invoke callee via `sol_invoke_signed_rust` |
| `0x23` | `CMD_CPI_CALLEE_CHECK` | CPI callee helper |
| `0x24` | `CMD_CPI_RECURSE` | Recursive CPI recording `stack_height` |
| `0x25` | `CMD_RETDATA_EDGE` | Return-data sizing, truncation, clearing, and propagation tests |
| `0x26` | `CMD_RETDATA_FAULT` | Return-data fault cases |
| `0x27` | `CMD_CPI_EDGE` | System/loader CPI, state sync, realloc, reentrancy, and fan-out tests |
| `0x28` | `CMD_CPI_FAULT` | CPI privilege, limit, pointer, and seed fault cases |
| `0x30` | `CMD_SYSCALLS` | Logging, memory, hashes, sysvars, stack height, and return data |
| `0x31` | `CMD_SYSCALL_MULTI3` | V3 `sol_multi3` 128-bit wrapping multiply |
| `0x32` | `CMD_SYSCALL_REALLOC_MEM` | Lazy realloc-padding expansion via memory-writing syscalls |
| `0x33` | `CMD_SYSCALL_REALLOC_FAULT` | Direct-mapping and syscall memory fault cases |
| `0x34` | `CMD_SYSCALL_CRYPTO_EXT` | `secp256r1`, `alt_bn128`, Curve25519/Ristretto, BLS12-381, `sol_big_mod_exp` |
| `0x35` | `CMD_SYSCALL_NEG` | Non-faulting syscall errors and syscall fault cases |
| `0x40` | `CMD_CU_BURN` | Deterministic CU burn loop |
| `0x50` | `CMD_REVERT_CUSTOM` | Return caller-supplied non-zero error code |
| `0x51` | `CMD_REVERT_ABORT` | Call `abort` |
| `0x52` | `CMD_REVERT_PANIC` | Call `sol_panic_("selftest.s", 10, 42, 7)` |
| `0x53` | `CMD_FAULT_DIV0` | Runtime 32/64-bit divide/mod by zero |
| `0x54` | `CMD_FAULT_DIV_OVERFLOW` | V2 signed `INT_MIN / -1` overflow |
| `0x55` | `CMD_FAULT_CALL_DEPTH` | Infinite BPF recursion (`frame_cnt == 64`) |
| `0x56` | `CMD_FAULT_ACCESS` | Unmapped, rodata, heap, stack, and region 0/1 faults |
| `0x57` | `CMD_FAULT_CALLX_OOB` | `callx` outside `.text` or into 2nd `lddw` slot |

## Commands with arguments

### CMD_ACCT_WRITE (0x10)

Copies `payload` into account 0 starting at `offset` via `sol_memcpy_`. If account 1 is a duplicate of account 0, verifies the first written byte is visible through account 1.

Accounts:

0. Writable data account
1. Duplicate of account 0 (optional)

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x10` |
| `1..9` | `u64` | `offset` |
| `9..` | bytes | `payload` |

### CMD_ACCT_REALLOC (0x11)

Resizes account 0 to `new_len`. When growing with `fill_byte` present, writes `fill_byte` to `data[new_len - 1]`, verifies readback, and asserts `data[old_len] == 0` if `new_len > old_len + 1`.

Accounts:

0. Writable program-owned account

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x11` |
| `1..9` | `u64` | `new_len` |
| `9` | `u8` | `fill_byte` (optional) |

### CMD_ACCT_TRANSFER (0x13)

Transfers `amount` lamports from account 0 to account 1. Returns `0x20F3` on insufficient balance.

Accounts:

0. Writable program-owned source account
1. Writable destination account

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x13` |
| `1..9` | `u64` | `amount` |

### CMD_ACCT_REALLOC_GROW_SHRK (0x15)

If `delta > 0`, grows account 0 by `delta`, writes and verifies `0x5A` at the new tail byte, then resizes it to `final_len`.

Accounts:

0. Writable program-owned account

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x15` |
| `1..9` | `u64` | `delta` |
| `9..17` | `u64` | `final_len` |

### CMD_ACCT_EDGE (0x16)

Byte `1` selects the subcommand (`u8`). All subcommands except `7` and `10` operate on account 0; subcommands `3` and `8` also use account 1.

| Sub | Extra bytes | Behavior |
| --- | --- | --- |
| `0` | — | Expand 0-byte account via `sol_memset_` + VM store, verify 10 KiB pad is zeroed, set length to 32 |
| `1` | — | Direct VM load from unexpanded 0-byte account (`InvalidRealloc` / `AccountDataTooSmall`) |
| `2` | — | Direct VM store to byte 0 of account 0 (`ReadonlyDataModified` / `ExternalAccountDataModified`) |
| `3` | — | Zero account 0 data and reassign its owner to account 1's pubkey |
| `4` | — | Overwrite account 0's owner with self program ID on an external account (`ModifiedProgramId`) |
| `5` | — | Account with length `10 MiB - 64`: `sol_memset_` 64 bytes to reach the exact 10 MiB cap |
| `6` | — | Account with length `10 MiB - 64`: `sol_memset_` 1 byte past the 10 MiB cap (`InvalidRealloc`) |
| `7` | `2..6`: `u32 offset` | Write and read 1 byte at `MM_HEAP + offset` (32 KiB / 256 KiB heap limit checks) |
| `8` | — | Drain account 0 down to 1 lamport into account 1 (`InsufficientFundsForRent`) |
| `9` | — | Write 1 byte into account 0 realloc padding and increment length (20 MiB tx-wide realloc cap) |
| `10` | — | Verify entrypoint ABI registers `r2..r5` and direct account pointer table |

### CMD_PDA_VERIFY (0x20)

Calls `sol_try_find_program_address([seed], program_id)`, verifies it matches account 0's pubkey and `sol_create_program_address([seed, bump], program_id)`, and sets 33-byte return data `[bump, pda[0..32]]`.

Accounts:

0. Expected PDA account

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x20` |
| `1..` | bytes | `seed` |

### CMD_CPI_C_SIGNED (0x21)

Invokes account 2 via `sol_invoke_signed_c` with `num_callee_accts` (`1` or `2`). If `seed_len > 0`, derives `[seed, bump]` as signer seeds and marks account 0 as signer.

Accounts:

0. PDA or first callee account
1. Second callee account
2. Callee program

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x21` |
| `1` | `u8` | `seed_len` |
| `2` | `u8` | `num_callee_accts` (`1` or `2`) |
| `3` | `u8` | `flags` |
| `4..4+seed_len` | bytes | `seed` |
| `4+seed_len..` | bytes | `callee_data` |

`flags` bitmask:

- `0x01`: verify 8-byte return data starts with `0xDE 0xAD 0xBE 0xEF` and `program_id` equals account 2
- `0x02`: write `0xA5` to byte 0 of account 1 before CPI
- `0x04`: verify account 1 grew after CPI and its last byte equals `0x5A`

### CMD_CPI_RUST_SIGNED (0x22)

Same layout (with byte `0` = `0x22`) and accounts as `CMD_CPI_C_SIGNED`, invoking `sol_invoke_signed_rust` instead of `sol_invoke_signed_c`.

### CMD_CPI_CALLEE_CHECK (0x23)

Callee helper for CPI tests. Sets 8-byte return data `[0xDE, 0xAD, 0xBE, 0xEF, sbpf_version, stack_height, acct0_is_signer, 0x42]`.

Accounts:

0. First account (checked for signer when `check_flags & 0x01`)
1. Writable data account (required when `check_flags & 0x02`)

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x23` |
| `1` | `u8` | `check_flags` |
| `2` | `u8` | `grow_bytes` |

`check_flags` bitmask:

- `0x01`: assert account 0 is a signer
- `0x02`: assert byte 0 of account 1 equals `0xA5`, overwrite it with `stack_height`, and if `grow_bytes > 0`, grow account 1 by `grow_bytes` and write `0x5A` at the new tail byte

### CMD_CPI_RECURSE (0x24)

Writes `stack_height` to byte `stack_height - 1` of account 0, then CPIs account 1 with `[0x24, depth - 1]` while `depth > 0`.

Accounts:

0. Writable data account (at least 8 bytes)
1. Callee program

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x24` |
| `1` | `u8` | `depth` |

### CMD_RETDATA_EDGE (0x25)

Byte `1` selects the subcommand (`u8`, defaults to `0`).

| Sub | Extra bytes | Accounts | Behavior |
| --- | --- | --- | --- |
| `0` | `2`: `u8 leave_data` (optional) | none | Self-contained checks: empty on entry, 1024B set/get, zero-len get with NULL and overlapping `dst == pid`, truncation, clear, get-after-clear. Leaves `"EDGE_OK!"` if `leave_data != 0` |
| `1` | — | callee program | Sets `"CALLER_DATA"`, CPIs `CMD_NOOP`, asserts return data is cleared to `0` |
| `2` | `2`: `u8 role`, `3`: `u8 overwrite` (roles `0`, `1`) | role `0`: programs B, C; role `1`: program C; role `2`: none | 3-level CPI `A -> B -> C`. Role `0` (`A`) expects `"FROM_C"` from C or `"FROM_B"` from B depending on `overwrite`; role `1` (`B`) sets `"PRE_B"`, calls C, checks `"FROM_C"`, optionally overwrites with `"FROM_B"`; role `2` (`C`) asserts empty on entry and sets `"FROM_C"` |

### CMD_RETDATA_FAULT (0x26)

Byte `1` selects the subcommand (`u8`, defaults to `0`).

| Sub | Behavior |
| --- | --- |
| `0` | `sol_set_return_data(buf, 1025)` (`ReturnDataTooLarge`) |
| `1` | `sol_get_return_data(buf, 8, buf + 4)` (`CopyOverlapping`) |
| `2` | `sol_get_return_data(rodata, 8, pid)` (`AccessViolation`) |
| `3` | `sol_set_return_data(0x500000000, 8)` (`AccessViolation`) |

### CMD_CPI_EDGE (0x27)

Byte `1` selects the subcommand (`u8`).

| Sub | Extra bytes | Accounts (in order) | Behavior |
| --- | --- | --- | --- |
| `0` | — | writable PDA, writable recipient, System Program | PDA-signed (`"cpisys"`) System Program `Transfer`, `Allocate`, `Assign` + writeback sync |
| `1` | — | two writable accounts, self program | Mutate lamports and data pre-CPI, call sub `2`, verify post-CPI sync |
| `2` | — | two writable accounts | Callee for sub `1` |
| `3` | — | writable account, self program | Pass account 0 as duplicate writable metas to sub `4`, verify writeback |
| `4` | — | writable account, duplicate of account 0 | Callee for sub `3` |
| `5` | `2..4`: `u16 callee_grow` | writable 32B account, self program | Grow account 0 by 6000B, then CPI `CMD_ACCT_REALLOC` by `+callee_grow` |
| `6` | — | program B, program A | Indirect reentrancy `A -> B` (calls sub `7` on program B) |
| `7` | — | program A | Indirect reentrancy `B -> A` (`ReentrancyNotAllowed`) |
| `8` | `2`: `u8 fault_after` (optional) | writable 32B account, writable recipient, self program | Callee closes account 0; verify sync; if `fault_after != 0`, write byte 0 (`ExternalAccountDataModified`) |
| `9` | — | writable 64B account, self program | Callee shrinks account 0 to 16B; read byte 15 OK, then read byte 16 (`InvalidRealloc`) |
| `10` | — | writable 32B account, self program | Duplicate metas with mixed read-only and writable privileges calling sub `11` |
| `11` | — | writable account, duplicate of account 0 | Callee for sub `10`; asserts merged writable privilege |
| `12` | — | self program | CPI `CMD_NOOP` (1 read-only account) then `CMD_SYSCALL_NEG(9)` to test inner CPI sibling inspection |
| `13` | — | writable buffer, PDA, writable recipient, `bpf_loader_upgradeable` | PDA-signed (`"cpilv3"`) buffer `SetAuthority` + `Close` |
| `14` | `2`: `u8 mode` (optional) | writable programdata, writable recipient, PDA, writable program, `bpf_loader_upgradeable` | PDA-signed (`"cpilv3"`) program `Close`: `mode=0` commit, `1` CPI closed program, `2` revert `0x2799` |
| `15` | `2`: `u8 inner_mode`, `3`: `u8 call_after` (optional) | writable B programdata, writable recipient, B PDA, writable program B, `bpf_loader_upgradeable` | Trampoline `A -> CPI(B, sub 14)` self-undeploy; if `call_after != 0`, CPI B again |
| `16` | `2`: `u8 mode` (optional) | writable programdata, writable program, writable buffer, writable spill, Rent, Clock, PDA, `bpf_loader_upgradeable` | PDA-signed (`"cpilv3"`) program `Upgrade`: `mode=0` commit, `1` CPI upgraded program (`DelayVisibility`), `2` `Close` in same block |
| `17` | `2`: `u8 count` | self program | Perform `count` sequential zero-account `CMD_NOOP` CPIs to self |
| `18` | `2`: `u8 fault_after` (optional) | writable 32B account, self program | Reassign account 0 owner to System pre-CPI; if `fault_after != 0`, write byte 0 post-CPI (`ExternalAccountDataModified`) |

### CMD_CPI_FAULT (0x28)

Byte `1` selects the subcommand (`u8`).

Accounts:

0. Target account (writable or read-only depending on subcommand)
1. Callee program (self, `bpf_loader` for sub `5`, or `bpf_loader_upgradeable` for sub `18`)

| Sub | Fault case |
| --- | --- |
| `0` | Unauthorized signer escalation (`PrivilegeEscalation`) |
| `1` | Wrong PDA signer seeds (`PrivilegeEscalation`) |
| `2` | Read-only to writable escalation (`PrivilegeEscalation`) |
| `3` | 17 signers (`TooManySigners`) |
| `4` | 17 seeds in one signer (`MaxSeedLengthExceeded`) |
| `5` | CPI to `bpf_loader` (`ProgramNotSupported`) |
| `6` | Instruction data 10241 bytes (`InstructionDataTooLarge`) |
| `7` | Rust CPI spoofed lamports pointer (`InvalidPointer`) |
| `8` | Rust CPI spoofed data pointer (`InvalidPointer`) |
| `9` | Rust CPI `lamports_box_addr` in input region (`InvalidPointer`) |
| `10` | Rust CPI `data_box_addr` in input region (`InvalidPointer`) |
| `11` | Executable account marked writable (`PrivilegeEscalation`) |
| `12` | 256 instruction accounts (`MaxInstructionAccountsExceeded`) |
| `13` | 256 account infos (`MaxInstructionAccountInfosExceeded`) |
| `14` | Callee program missing from caller accounts (`MissingAccount`) |
| `15` | Signer seed length 33 (`MaxSeedLengthExceeded`) |
| `16` | Signer seeds land on ed25519 curve (`BadSeeds`) |
| `17` | `SolAccountInfo.data_len` set to `orig + 10241` (`InvalidRealloc`) |
| `18` | `bpf_loader_upgradeable::InitializeBuffer` via CPI (`ProgramNotSupported`) |
| `19` | `SolAccountMeta.is_writable = 2` (`InvalidArgument`) |
| `20` | `SolAccountMeta` references unknown pubkey (`MissingAccount`) |
| `21` | `SolInstruction.program_id` references unknown pubkey (`MissingAccount`) |

### CMD_SYSCALL_REALLOC_MEM (0x32)

Byte `1` selects the subcommand (`u8`). Optional byte `2` (`bump_len`, `u8`): if non-zero, bumps account 0's data length to `192` after verifying the syscall expanded the 10 KiB realloc padding.

Accounts:

0. Writable program-owned account with 128 bytes of data

| Sub | Syscall under test |
| --- | --- |
| `0` | `sol_memcpy_` (`data[0..32]` -> `data[128..160]`) |
| `1` | `sol_memmove_` (overlapping across byte 128: `[112..128]` -> `[120..136]`) |
| `2` | `sol_memset_` (spanning byte 128: `[124..140]`) |
| `3` | `sol_memcmp_` (`i32` result written to `data[128]`) |
| `4` | `sol_sha256` |
| `5` | `sol_keccak256` |
| `6` | `sol_poseidon` |
| `7` | `sol_create_program_address` |
| `8` | `sol_try_find_program_address` (split outputs: PDA in data, bump in pad) |
| `9` | `sol_get_return_data` (split outputs: data in data, `program_id` in pad) |
| `10` | `sol_secp256k1_recover` |
| `11` | `sol_big_mod_exp` |
| `12` | `sol_curve_group_op` (Ed25519 add) |
| `13` | `sol_curve_multiscalar_mul` (Ed25519 MSM) |
| `14` | `sol_curve_decompress` (BLS12-381 G1 BE) |
| `15` | `sol_curve_pairing_map` (BLS12-381 BE) |
| `16` | `sol_alt_bn128_group_op` (G1 add BE) |
| `17` | `sol_alt_bn128_compression` (G1 compress BE) |
| `18` | `sol_get_processed_sibling_instruction` (expects prior sibling `CMD_NOOP` with 0 accounts) |
| `19` | `sol_memset_` at exact last byte of 10 KiB pad (`data[10367]`) |
| `20` | `sol_sha512` (feature-gated) |
| `21` | `sol_curve_decompress` (secp256r1 BE, feature-gated) |

### CMD_SYSCALL_REALLOC_FAULT (0x33)

Byte `1` selects the subcommand (`u8`).

Accounts:

0. Account with 128 bytes of data (writable, except subs `7` and `8` which require read-only)

| Sub | Fault case |
| --- | --- |
| `0` | Direct VM load from unexpanded padding (`AccessViolation`) |
| `1` | `sol_memcmp_` read from unexpanded padding (`AccessViolation`) |
| `2` | `sol_set_return_data` read from unexpanded padding (`AccessViolation`) |
| `3` | Zero-len `sol_memset_` does not expand; subsequent load faults (`AccessViolation`) |
| `4` | Zero-len `sol_memcpy_` does not expand; subsequent load faults (`AccessViolation`) |
| `5` | `sol_memset_` spanning metadata -> account-data region boundary (`AccessViolation`) |
| `6` | `sol_memset_` spanning end of 10 KiB padding (`AccessViolation`) |
| `7` | `sol_memset_` to read-only account existing data (`AccessViolation`) |
| `8` | `sol_memset_` to read-only account realloc padding (`AccessViolation`) |
| `9` | `sol_get_clock_sysvar` into input/realloc region (`InvalidPointer`) |
| `10` | `sol_get_sysvar` into input/realloc region (`InvalidPointer`) |
| `11` | `sol_get_clock_sysvar` with unaligned heap pointer (`UnalignedPointer`) |
| `12` | `sol_memcmp_` with unaligned `i32` output in padding (`UnalignedPointer`) |
| `13` | `sol_try_find_program_address` overlapping outputs across byte 128 (`CopyOverlapping`) |
| `14` | `sol_memcpy_` overlapping across byte 128 (`CopyOverlapping`) |
| `15` | `sol_get_processed_sibling_instruction` overlapping `pid` and `data_out` (`CopyOverlapping`) |
| `16` | `sol_invoke_signed_c` with `account_infos` in input/realloc region (`InvalidPointer`) |
| `17` | `sol_get_last_restart_slot` into input/realloc region (`InvalidPointer`) |
| `18` | `sol_get_epoch_rewards_sysvar` into input/realloc region (`InvalidPointer`) |
| `19` | `sol_get_epoch_rewards_sysvar` with 8B-aligned (non-16B-aligned) heap pointer (`UnalignedPointer`) |

### CMD_SYSCALL_NEG (0x35)

Byte `1` selects the subcommand (`u8`, defaults to `0`).

| Sub | Behavior |
| --- | --- |
| `0` | Non-faulting error returns and boundary inputs across curve, `alt_bn128`, Poseidon, secp256k1, `big_mod_exp`, sysvars, `log_data`, and PDA syscalls |
| `1` | `sol_log_` invalid UTF-8 |
| `2` | `sol_curve_validate_point` invalid `curve_id = 99` (`InvalidAttribute`) |
| `3` | `sol_alt_bn128_group_op` invalid `op = 99` (`InvalidAttribute`) |
| `4` | `sol_big_mod_exp` even modulus (`InvalidAttribute`) |
| `5` | `sol_big_mod_exp` `base_len = 513` (`InvalidLength`) |
| `6` | `sol_poseidon` invalid `params = 1` |
| `7` | `sol_sha256` `vals_len = 20001` |
| `8` | `sol_poseidon` `vals_len = 13` (`InvalidLength`) |
| `9` | Inner CPI sibling check (invoked by `CMD_CPI_EDGE` sub `12`) |
| `10` | `sol_poseidon` invalid `endianness = 2` |
| `11` | `sol_keccak256` `vals_len = 20001` |
| `12` | `sol_sha512` `vals_len = 20001` |

### CMD_CU_BURN (0x40)

Executes a countdown loop for `iters` iterations (~3 CUs/iter). If `log_cu` is non-zero, calls `sol_log_compute_units_` before returning.

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x40` |
| `1..9` | `u64` | `iters` |
| `9` | `u8` | `log_cu` (optional) |

### CMD_REVERT_CUSTOM (0x50)

Returns `err_code` in `r0`. If `mutate_acct0` is non-zero and at least one account is passed, flips byte 0 of account 0 (`^= 0xFF`) first to test state rollback.

Accounts:

0. Writable account (optional; mutated when `mutate_acct0` is non-zero)

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x50` |
| `1..9` | `u64` | `err_code` |
| `9` | `u8` | `mutate_acct0` (optional) |

### CMD_REVERT_ABORT (0x51)

Calls `abort`. If `mutate_acct0` is non-zero and at least one account is passed, flips byte 0 of account 0 (`^= 0xFF`) first.

Accounts:

0. Writable account (optional; mutated when `mutate_acct0` is non-zero)

| Bytes | Type | Field |
| --- | --- | --- |
| `0` | `u8` | `0x51` |
| `1` | `u8` | `mutate_acct0` (optional) |

### CMD_FAULT_DIV0 (0x53)

Byte `1` selects the subcommand (`u8`, defaults to `0`). On v0/v1/v3 (without PQR), subs `4`–`7` fall back to unsigned `div`/`mod`.

| Sub | Operation |
| --- | --- |
| `0` | 64-bit unsigned div by `0` |
| `1` | 32-bit unsigned div by `0x1_0000_0000` (zero low 32 bits) |
| `2` | 64-bit unsigned mod/rem by `0` |
| `3` | 32-bit unsigned mod/rem by `0x1_0000_0000` |
| `4` | V2 `sdiv32` by `0x1_0000_0000` |
| `5` | V2 `sdiv64` by `0` |
| `6` | V2 `srem32` by `0x1_0000_0000` |
| `7` | V2 `srem64` by `0` |

### CMD_FAULT_DIV_OVERFLOW (0x54)

V2 only (returns `0xEE00` on v0/v1/v3). Byte `1` selects the subcommand (`u8`, defaults to `0`).

| Sub | Operation |
| --- | --- |
| `0` | `sdiv32` imm (`INT32_MIN / -1`) |
| `1` | `sdiv32` reg (`INT32_MIN / -1`) |
| `2` | `sdiv64` imm (`INT64_MIN / -1`) |
| `3` | `sdiv64` reg (`INT64_MIN / -1`) |
| `4` | `srem32` imm (`INT32_MIN % -1`) |
| `5` | `srem32` reg (`INT32_MIN % -1`) |
| `6` | `srem64` imm (`INT64_MIN % -1`) |
| `7` | `srem64` reg (`INT64_MIN % -1`) |

### CMD_FAULT_ACCESS (0x56)

Byte `1` selects the subcommand (`u8`, defaults to `0`).

| Sub | Fault case |
| --- | --- |
| `0` | Load from unmapped region `0x500000000` (`AccessViolation`) |
| `1` | Store to `.rodata` (`AccessViolation`) |
| `2` | Store past 256 KiB heap max at `0x300040000` (`AccessViolation`) |
| `3` | Store past stack top at `0x200040000` (`StackAccessViolation` / `AccessViolation`) |
| `4` | Region 0/1 split check: load `0x0` on v0–v2 (unmapped), load `0x100000000` on v3+ (execute-only `.text`) |

### CMD_FAULT_CALLX_OOB (0x57)

Byte `1` selects the subcommand (`u8`, defaults to `0`).

| Sub | Fault case |
| --- | --- |
| `0` | `callx` to `MM_STACK` (`CallOutsideTextSegment`) |
| `1` | `callx` into 2nd 8-byte slot of `lddw` (`UnsupportedInstruction`; falls back to sub `0` on v2) |
