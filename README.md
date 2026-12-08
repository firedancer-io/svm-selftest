# svm-selftest

Build ELFs:

```bash
make build
```

Advanced usage:

```bash
python3 build.py
python3 sbpf_asm.py -v 3 asm/selftest.s -o selftest_v3.so
```

`build.py` outputs:
- `selftest_v{0,1,2,3}.so`: selftest programs
- `neg_*.so`: invalid ELFs meant to be rejected by the loader or verifier
- `exec_overrun_*.so`, `v*_call_*.so`, `gate_*.so`: small probes

## Instruction data

`instr_data[0]` specifies the command.

| Cmd | Name | Summary |
|---|---|---|
| `0x00` | `CMD_NOOP` | Return `0` |
| `0x01..0x07` | `CMD_ISA_*` | Run one ISA suite (`ALU32`, `ALU64`, `PQR`, `ENDIAN`, `MEM`, `JMP`, `CALL`) |
| `0x08` | `CMD_ISA_ALL` | Run all ISA suites |
| `0x10` | `CMD_ACCT_WRITE` | `[0x10, off:u64, bytes...]` write `acct[0]`, check duplicate `acct[1]` |
| `0x11` | `CMD_ACCT_REALLOC` | `[0x11, new_len:u64, opt fill:u8]` resize `acct[0]` |
| `0x12` | `CMD_ACCT_CLOSE` | Drain `acct[0]` into `acct[1]`, zero data, reset owner to System |
| `0x13` | `CMD_ACCT_TRANSFER` | `[0x13, amount:u64]` transfer lamports `acct[0]` -> `acct[1]` |
| `0x14` | `CMD_ACCT_UNBALANCED` | Credit `acct[0]` by 1 lamport (`UnbalancedInstruction`) |
| `0x15` | `CMD_ACCT_REALLOC_GROW_SHRK` | `[0x15, delta:u64, final_len:u64]` grow, write tail, then shrink |
| `0x16` | `CMD_ACCT_EDGE` | `[0x16, sub (0..10)]` realloc caps, heap/CU bounds, rent, owner changes, entrypoint ABI |
| `0x20` | `CMD_PDA_VERIFY` | `[0x20, seed...]` verify `acct[0]` PDA and set 33B return data |
| `0x21` | `CMD_CPI_C_SIGNED` | `[0x21, seed_len, naccts, flags, seed..., callee_data...]` via `sol_invoke_signed_c` |
| `0x22` | `CMD_CPI_RUST_SIGNED` | Same via `sol_invoke_signed_rust` |
| `0x23` | `CMD_CPI_CALLEE_CHECK` | `[0x23, check_flags, grow_bytes]` CPI callee helper |
| `0x24` | `CMD_CPI_RECURSE` | `[0x24, depth]` recursive CPI tracking `stack_height` |
| `0x25` | `CMD_RETDATA_EDGE` | `[0x25, sub, ...]` return-data sizing, truncation, clearing, and propagation |
| `0x26` | `CMD_RETDATA_FAULT` | `[0x26, sub (0..3)]` return-data fault cases |
| `0x27` | `CMD_CPI_EDGE` | `[0x27, sub (0..18)]` System/loader CPI, state sync, nested realloc, reentrancy, fan-out |
| `0x28` | `CMD_CPI_FAULT` | `[0x28, sub (0..21)]` privilege escalation, bad pointers/seeds, limits, missing accounts |
| `0x30` | `CMD_SYSCALLS` | Logging, memory, hashes, sysvars, stack height, return data |
| `0x31` | `CMD_SYSCALL_MULTI3` | V3 `sol_multi3` 128-bit multiply |
| `0x32` | `CMD_SYSCALL_REALLOC_MEM` | `[0x32, sub (0..21), opt bump_len]` realloc-padding expansion via memory-writing syscalls |
| `0x33` | `CMD_SYSCALL_REALLOC_FAULT` | `[0x33, sub (0..19)]` direct-mapping and syscall memory faults |
| `0x34` | `CMD_SYSCALL_CRYPTO_EXT` | `secp256r1`, `alt_bn128`, Curve25519/Ristretto, BLS12-381, `sol_big_mod_exp` |
| `0x35` | `CMD_SYSCALL_NEG` | `[0x35, sub (0..12)]` non-faulting syscall errors, zero-len inputs, and syscall faults |
| `0x40` | `CMD_CU_BURN` | `[0x40, iters:u64, opt log:u8]` deterministic CU burn loop |
| `0x50` | `CMD_REVERT_CUSTOM` | `[0x50, err:u64, opt mutate:u8]` return custom error (with optional state mutation) |
| `0x51` | `CMD_REVERT_ABORT` | `[0x51, opt mutate:u8]` call `abort` |
| `0x52` | `CMD_REVERT_PANIC` | Call `sol_panic_` |
| `0x53` | `CMD_FAULT_DIV0` | `[0x53, sub (0..7)]` 32/64-bit div/mod by zero |
| `0x54` | `CMD_FAULT_DIV_OVERFLOW` | `[0x54, sub (0..7)]` V2 signed div/rem `INT_MIN / -1` overflow |
| `0x55` | `CMD_FAULT_CALL_DEPTH` | Infinite BPF call recursion (`frame_cnt == 64`) |
| `0x56` | `CMD_FAULT_ACCESS` | `[0x56, sub (0..4)]` unmapped, rodata, heap/stack OOB, and region 0/1 faults |
| `0x57` | `CMD_FAULT_CALLX_OOB` | `[0x57, opt sub]` `callx` outside `.text` or into 2nd `lddw` slot |
