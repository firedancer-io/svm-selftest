#!/usr/bin/env python3
"""
Build all sBPF selftest on-chain program ELF binaries (v0, v1, v2, v3, and optionally v4).

Usage:
  python3 build.py [-o OUT_DIR] [--versions 0,1,2,3]
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sbpf_asm import Assembler


def _patch_first_text_insn(elf: bytearray, version: int, insn_idx: int, raw_u64: int) -> bytes:
    """Locate .text in an ELF emitted by sbpf_asm and patch 8-byte instruction slot insn_idx."""
    # Try PT_LOAD with PF_X (flag 0x1) first — works for strict v3+ ELFs (which have no shdrs)
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    for i in range(e_phnum):
        ph = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset = struct.unpack_from("<IIQ", elf, ph)
        if p_type == 1 and (p_flags & 1):  # PT_LOAD && PF_X
            struct.pack_into("<Q", elf, p_offset + insn_idx * 8, raw_u64)
            return bytes(elf)
    # Fallback: parse ELF64 section headers (v0-v2)
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    str_sh = e_shoff + e_shstrndx * e_shentsize
    str_off = struct.unpack_from("<Q", elf, str_sh + 24)[0]
    for i in range(e_shnum):
        sh = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", elf, sh)[0]
        end = elf.index(b"\x00", str_off + sh_name)
        name = bytes(elf[str_off + sh_name : end])
        if name == b".text":
            text_off = struct.unpack_from("<Q", elf, sh + 24)[0]
            struct.pack_into("<Q", elf, text_off + insn_idx * 8, raw_u64)
            return bytes(elf)
    raise RuntimeError(f".text not found in v{version} ELF")


def build_negative_corpus(neg_dir: Path) -> None:
    """Emit intentionally invalid ELFs that both Firedancer and Agave verifiers must reject."""
    neg_dir.mkdir(parents=True, exist_ok=True)

    direct_cases = [
        ("neg_v0_r10_dst.so",        0, "mov64 r10, 0\nexit\n"),
        ("neg_v3_r10_dst.so",        3, "mov64 r10, 0\nexit\n"),
        ("neg_v0_div0_imm.so",       0, "div64 r1, 0\nexit\n"),
        ("neg_v2_sdiv0_imm.so",      2, "sdiv64 r1, 0\nexit\n"),
        ("neg_v3_shift_oob.so",      3, "lsh64 r1, 64\nexit\n"),
        ("neg_v0_alloc_free.so",     0, "syscall sol_alloc_free_\nexit\n"),
        ("neg_v1_unaligned_stk.so",  1, "add64 r10, -16\nexit\n"),
    ]
    for fname, ver, src in direct_cases:
        elf = Assembler(version=ver).assemble(src, filename=fname)
        (neg_dir / fname).write_bytes(elf)

    # Patched bytecode cases: invalid reg > 10, V2 disallowed LDDW, jump out of code, jump into middle of LDDW, invalid opcode
    # mov64 r12, 0: op=0xB7, regs=0x0C (dst=12), off=0, imm=0
    base_reg = bytearray(Assembler(version=0).assemble("mov64 r0, 0\nexit\n", filename="bad_reg"))
    (neg_dir / "neg_v0_bad_reg.so").write_bytes(
        _patch_first_text_insn(base_reg, 0, 0, struct.unpack("<Q", struct.pack("<BBhi", 0xB7, 0x0C, 0, 0))[0])
    )
    # V2 disallowed LDDW (op=0x18)
    base_v2 = bytearray(Assembler(version=2).assemble("mov64 r0, 0\nmov64 r0, 0\nexit\n", filename="v2_lddw"))
    (neg_dir / "neg_v2_lddw.so").write_bytes(
        _patch_first_text_insn(base_v2, 2, 0, struct.unpack("<Q", struct.pack("<BBhi", 0x18, 0x01, 0, 0))[0])
    )
    # ja +10: op=0x05, regs=0, off=+10, imm=0
    base_v0 = bytearray(Assembler(version=0).assemble("mov64 r0, 0\nexit\n", filename="jmp_oob"))
    (neg_dir / "neg_v0_jmp_oob.so").write_bytes(
        _patch_first_text_insn(base_v0, 0, 0, struct.unpack("<Q", struct.pack("<BBhi", 0x05, 0, 10, 0))[0])
    )
    # ja +1 over first half of lddw -> lands on second 8B slot of lddw!
    base_lddw = bytearray(
        Assembler(version=0).assemble(
            "mov64 r0, 0\nlddw r1, 0x1122334455667788\nexit\n", filename="jmp_lddw"
        )
    )
    (neg_dir / "neg_v0_jmp_lddw_mid.so").write_bytes(
        _patch_first_text_insn(base_lddw, 0, 0, struct.unpack("<Q", struct.pack("<BBhi", 0x05, 0, 1, 0))[0])
    )
    # Invalid opcode 0xFF in V3
    base_v3 = bytearray(Assembler(version=3).assemble("mov64 r0, 0\nexit\n", filename="bad_op"))
    (neg_dir / "neg_v3_bad_op.so").write_bytes(
        _patch_first_text_insn(base_v3, 3, 0, struct.unpack("<Q", struct.pack("<BBhi", 0xFF, 0, 0, 0))[0])
    )
    # Invalid endian immediate: be r1, 24 (op=0xDC, dst=1, imm=24) -> INVALID_END_IMM
    base_end = bytearray(Assembler(version=0).assemble("mov64 r0, 0\nexit\n", filename="bad_end"))
    (neg_dir / "neg_v0_bad_end_imm.so").write_bytes(
        _patch_first_text_insn(base_end, 0, 0, struct.unpack("<Q", struct.pack("<BBhi", 0xDC, 1, 0, 24))[0])
    )
    # Incomplete LDDW as last 8B slot in .text (op=0x18 at slot 1 of 2-slot text) -> INCOMPLETE_LDQ
    base_inc = bytearray(Assembler(version=0).assemble("mov64 r0, 0\nexit\n", filename="inc_ldq"))
    (neg_dir / "neg_v0_incomplete_ldq.so").write_bytes(
        _patch_first_text_insn(base_inc, 0, 1, struct.unpack("<Q", struct.pack("<BBhi", 0x18, 1, 0, 0))[0])
    )
    # LDDW followed by non-zero-op 2nd slot -> LDQ_NO_ADDL_IMM
    base_ldq2 = bytearray(Assembler(version=0).assemble("lddw r1, 0x1122334455667788\nexit\n", filename="ldq_bad2"))
    (neg_dir / "neg_v0_ldq_bad_next.so").write_bytes(
        _patch_first_text_insn(base_ldq2, 0, 1, struct.unpack("<Q", struct.pack("<BBhi", 0xB7, 0, 0, 0))[0])
    )
    # Invalid src register > 10: add64 r0, r11 (op=0x0F, regs=0xB0: src=11, dst=0) -> INVALID_SRC_REG
    base_src = bytearray(Assembler(version=0).assemble("mov64 r0, 0\nexit\n", filename="bad_src"))
    (neg_dir / "neg_v0_bad_src_reg.so").write_bytes(
        _patch_first_text_insn(base_src, 0, 0, struct.unpack("<Q", struct.pack("<BBhi", 0x0F, 0xB0, 0, 0))[0])
    )
    # V3 CALLX with r10 (dst=10 > 9, op=0x8D) -> FD_CHECK_CALL_REG_DST / InvalidRegister
    base_c3 = bytearray(Assembler(version=3).assemble("mov64 r0, 0\nexit\n", filename="callx_r10"))
    (neg_dir / "neg_v3_callx_r10.so").write_bytes(
        _patch_first_text_insn(base_c3, 3, 0, struct.unpack("<Q", struct.pack("<BBhi", 0x8D, 0x0A, 0, 0))[0])
    )
    # V3 strict ELF: writable .text segment (PF_W | PF_X = 3 on PT_LOAD)
    w_elf = bytearray(Assembler(version=3).assemble("mov64 r0, 0\nexit\n", filename="writable_text"))
    e_phoff = struct.unpack_from("<Q", w_elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", w_elf, 54)
    for i in range(e_phnum):
        ph = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", w_elf, ph)
        if p_type == 1 and (p_flags & 1):
            struct.pack_into("<I", w_elf, ph + 4, p_flags | 2)  # add PF_W!
            break
    (neg_dir / "neg_v3_writable_text.so").write_bytes(bytes(w_elf))
    # V0 CALL_IMM to OOB relative PC (op=0x85, regs=0, imm=100) -> RelativeJumpOutOfBounds
    base_c0 = bytearray(Assembler(version=0).assemble("mov64 r0, 0\nexit\n", filename="call_oob_v0"))
    (neg_dir / "neg_v0_call_oob.so").write_bytes(
        _patch_first_text_insn(base_c0, 0, 0, struct.unpack("<Q", struct.pack("<BBhi", 0x85, 0x00, 0, 100))[0])
    )
    # Invalid e_flags = 99 (unsupported sBPF version)
    ef_elf = bytearray(Assembler(version=3).assemble("mov64 r0, 0\nexit\n", filename="bad_eflags"))
    struct.pack_into("<I", ef_elf, 48, 99)
    (neg_dir / "neg_v3_bad_eflags.so").write_bytes(bytes(ef_elf))
    print(f"built {len(direct_cases) + 13} negative verifier ELFs in {neg_dir}")


def build_probe_elfs(probe_dir: Path) -> None:
    """Emit small probe ELFs for runtime ExecutionOverrun, V3 CALL_IMM faults, and feature-gate OFF tests."""
    probe_dir.mkdir(parents=True, exist_ok=True)
    # Valid ELFs that pass verification & JIT, but fall off end of .text without exit -> ExecutionOverrun
    for ver in (0, 3):
        elf = Assembler(version=ver).assemble("mov64 r0, 0\nmov64 r0, 1\n", filename=f"overrun_v{ver}")
        (probe_dir / f"exec_overrun_v{ver}.so").write_bytes(elf)
    # V3 runtime CALL_IMM (0x85, static_syscalls) fault probes:
    #   1) src=1, imm=+100  (target_pc >= text_cnt -> UnsupportedInstruction)
    #   2) src=1, imm=-100  (target_pc < 0         -> UnsupportedInstruction)
    #   3) src=1, imm=+1    (lands on 2nd slot of LDDW at pc=2, opcode 0x00 -> UnsupportedInstruction)
    #   4) src=2, imm=0     (invalid src neither 0 nor 1 -> UnsupportedInstruction)
    v3_call_probes = [
        ("v3_call_imm_oob_pos.so",  "mov64 r0, 0\nexit\n",                      0, (0x85, 0x10, 0, 100)),
        ("v3_call_imm_oob_neg.so",  "mov64 r0, 0\nexit\n",                      0, (0x85, 0x10, 0, -100)),
        ("v3_call_imm_mid_lddw.so", "mov64 r0, 0\nlddw r1, 0x1122334455667788\nexit\n", 0, (0x85, 0x10, 0, 1)),
        ("v3_call_imm_bad_src.so",  "mov64 r0, 0\nexit\n",                      0, (0x85, 0x20, 0, 0)),
    ]
    for fname, src, slot, tup in v3_call_probes:
        elf = bytearray(Assembler(version=3).assemble(src, filename=fname))
        (probe_dir / fname).write_bytes(
            _patch_first_text_insn(elf, 3, slot, struct.unpack("<Q", struct.pack("<BBhi", *tup))[0])
        )
    # V0 runtime CALL_IMM probes:
    #   1) recursive `call entrypoint` -> returns 0 cleanly!
    #   2) `0x85` with imm=-1 and no relocation -> passes loader/verifier, faults UnsupportedInstruction at runtime!
    (probe_dir / "v0_call_entrypoint.so").write_bytes(
        Assembler(version=0).assemble(
            ".globl entrypoint\nentrypoint:\njeq r1, 0, done\nmov64 r1, 0\ncall entrypoint\ndone:\nmov64 r0, 0\nexit\n",
            filename="v0_call_entrypoint.so",
        )
    )
    elf_bad = bytearray(Assembler(version=0).assemble("mov64 r0, 0\nexit\n", filename="v0_call_bad_hash.so"))
    (probe_dir / "v0_call_bad_hash.so").write_bytes(
        _patch_first_text_insn(elf_bad, 0, 0, struct.unpack("<Q", struct.pack("<BBhi", 0x85, 0x00, 0, -1))[0])
    )
    # Feature-gated syscall probe ELFs (V0 tests load-time rejection; V3 tests runtime rejection!)
    gates = [
        ("gate_sha512_v0.so",      0, "syscall sol_sha512\nexit\n"),
        ("gate_big_mod_exp_v0.so", 0, "syscall sol_big_mod_exp\nexit\n"),
        ("gate_sha512_v3.so",      3, "syscall sol_sha512\nexit\n"),
        ("gate_big_mod_exp_v3.so", 3, "syscall sol_big_mod_exp\nexit\n"),
        ("gate_multi3_v3.so",      3, "syscall sol_multi3\nexit\n"),
        ("gate_secp256r1_v3.so",   3, "mov64 r1, 0x87\nlddw r2, 0x300000000\nsyscall sol_curve_validate_point\nexit\n"),
    ]
    for fname, ver, src in gates:
        elf = Assembler(version=ver).assemble(src, filename=fname)
        (probe_dir / fname).write_bytes(elf)
    print(f"built {2 + len(v3_call_probes) + 2 + len(gates)} probe ELFs in {probe_dir}")


def main() -> int:
    here = Path(__file__).resolve().parent
    default_out = here / "out"
    ap = argparse.ArgumentParser(description="Build sBPF selftest ELF programs for all versions")
    ap.add_argument(
        "-o",
        "--out-dir",
        type=Path,
        default=default_out,
        help="Output directory for *.so binaries (default: out)",
    )
    ap.add_argument(
        "--versions",
        default="0,1,2,3",
        help="Comma-separated sBPF versions to build (default: 0,1,2,3; supports 0..4)",
    )
    ap.add_argument(
        "--source",
        type=Path,
        default=here / "asm" / "selftest.s",
        help="Top-level assembly file (default: asm/selftest.s)",
    )
    args = ap.parse_args()

    versions = [int(v.strip()) for v in args.versions.split(",") if v.strip()]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    src_text = args.source.read_text(encoding="utf-8")

    for v in versions:
        asm = Assembler(version=v)
        elf = asm.assemble(src_text, filename=str(args.source), base_dir=args.source.parent)
        out_path = args.out_dir / f"selftest_v{v}.so"
        out_path.write_bytes(elf)
        print(
            f"built {out_path}  "
            f"(sbpf_v{v}, {len(elf):6d} bytes, {asm.text_cnt:4d} insn slots, "
            f"{asm.rodata_raw_sz:3d} B rodata, {len(asm.syscalls_used):2d} syscalls)"
        )
    build_negative_corpus(args.out_dir)
    build_probe_elfs(args.out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
