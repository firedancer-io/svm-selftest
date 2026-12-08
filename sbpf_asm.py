#!/usr/bin/env python3
"""
sBPF assembler and ELF64 linker.

sBPF version TLDR:
  - v0: Classic sBPF (automatic 4KB stack frames, LDDW, LE/BE, MUL/DIV/MOD,
        sign-extending ALU32 add/sub/mul, callx imm, dynamic syscalls, lenient ELF)
  - v1: SIMD-0166 manual stack frame bump (r10 += imm*64), same opcodes as v0
  - v2: SIMD-0166 + SIMD-0173 + SIMD-0174 (PQR mul/div/rem ops, HOR64 instead of
        LDDW, moved memory opcode classes, swapped sub_imm operands, explicit
        zero/sign-extension, no NEG/LE, callx src_reg, lenient ELF)
  - v3: SIMD-0178 + SIMD-0189 + SIMD-0377 (static syscalls, strict ELF headers,
        lower rodata vaddr @ 0x0, JMP32, callx dst_reg, classic ALU/mem/LDDW/LE/NEG)
  - v4: Same ISA/ELF rules as v3 with e_flags = 4
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Murmur3-32 hash (exact match with Solana / Firedancer fd_murmur3_32)
# ---------------------------------------------------------------------------

def murmur3_32(data: bytes, seed: int = 0) -> int:
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    m32 = 0xFFFFFFFF
    h = seed & m32
    length = len(data)
    nblocks = length // 4

    for i in range(nblocks):
        k = struct.unpack_from("<I", data, i * 4)[0]
        k = (k * c1) & m32
        k = ((k << 15) | (k >> 17)) & m32
        k = (k * c2) & m32
        h ^= k
        h = ((h << 13) | (h >> 19)) & m32
        h = (h * 5 + 0xE6546B64) & m32

    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & m32
        k1 = ((k1 << 15) | (k1 >> 17)) & m32
        k1 = (k1 * c2) & m32
        h ^= k1

    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & m32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & m32
    h ^= h >> 16
    return h


# ---------------------------------------------------------------------------
# Version feature matrix (exact match with src/ballet/sbpf/fd_sbpf_loader.h)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SbpfFeatures:
    version: int
    manual_stack: bool
    enable_pqr: bool
    explicit_sext: bool
    swap_sub_imm: bool
    disable_neg: bool
    callx_uses_src: bool
    disable_lddw: bool
    disable_le: bool
    move_mem_classes: bool
    static_syscalls: bool
    strict_elf: bool
    lower_rodata_vaddr: bool
    enable_jmp32: bool
    callx_uses_dst: bool

    @staticmethod
    def for_version(v: int) -> "SbpfFeatures":
        if v not in (0, 1, 2, 3, 4):
            raise ValueError(f"Unsupported sBPF version: {v} (expected 0..4)")
        return SbpfFeatures(
            version=v,
            manual_stack=(v in (1, 2)),
            enable_pqr=(v == 2),
            explicit_sext=(v == 2),
            swap_sub_imm=(v == 2),
            disable_neg=(v == 2),
            callx_uses_src=(v == 2),
            disable_lddw=(v == 2),
            disable_le=(v == 2),
            move_mem_classes=(v == 2),
            static_syscalls=(v >= 3),
            strict_elf=(v >= 3),
            lower_rodata_vaddr=(v >= 3),
            enable_jmp32=(v >= 3),
            callx_uses_dst=(v >= 3),
        )

    def constants(self) -> Dict[str, int]:
        return {
            "SBPF_VERSION": self.version,
            "HAS_MANUAL_STACK": int(self.manual_stack),
            "HAS_PQR": int(self.enable_pqr),
            "HAS_EXPLICIT_SEXT": int(self.explicit_sext),
            "HAS_SWAP_SUB_IMM": int(self.swap_sub_imm),
            "HAS_DISABLE_NEG": int(self.disable_neg),
            "HAS_NEG": int(not self.disable_neg),
            "CALLX_USES_SRC": int(self.callx_uses_src),
            "CALLX_USES_DST": int(self.callx_uses_dst),
            "CALLX_USES_IMM": int(not self.callx_uses_src and not self.callx_uses_dst),
            "HAS_LDDW": int(not self.disable_lddw),
            "HAS_HOR64": int(self.disable_lddw),
            "HAS_LE": int(not self.disable_le),
            "HAS_MOVED_MEM": int(self.move_mem_classes),
            "HAS_STATIC_SYSCALLS": int(self.static_syscalls),
            "HAS_STRICT_ELF": int(self.strict_elf),
            "HAS_LOWER_RODATA": int(self.lower_rodata_vaddr),
            "HAS_JMP32": int(self.enable_jmp32),
        }


# ---------------------------------------------------------------------------
# Opcode tables
# ---------------------------------------------------------------------------

REGS: Dict[str, int] = {f"r{i}": i for i in range(11)}

# ALU32 / ALU64: mnemonic -> (imm_op, reg_op, v2_forbidden)
ALU_OPS: Dict[str, Tuple[int, int, bool]] = {
    "add32":  (0x04, 0x0C, False),
    "sub32":  (0x14, 0x1C, False),
    "mul32":  (0x24, 0x2C, True),
    "div32":  (0x34, 0x3C, True),
    "or32":   (0x44, 0x4C, False),
    "and32":  (0x54, 0x5C, False),
    "lsh32":  (0x64, 0x6C, False),
    "rsh32":  (0x74, 0x7C, False),
    "mod32":  (0x94, 0x9C, True),
    "xor32":  (0xA4, 0xAC, False),
    "mov32":  (0xB4, 0xBC, False),
    "arsh32": (0xC4, 0xCC, False),

    "add64":  (0x07, 0x0F, False),
    "sub64":  (0x17, 0x1F, False),
    "mul64":  (0x27, 0x2F, True),
    "div64":  (0x37, 0x3F, True),
    "or64":   (0x47, 0x4F, False),
    "and64":  (0x57, 0x5F, False),
    "lsh64":  (0x67, 0x6F, False),
    "rsh64":  (0x77, 0x7F, False),
    "mod64":  (0x97, 0x9F, True),
    "xor64":  (0xA7, 0xAF, False),
    "mov64":  (0xB7, 0xBF, False),
    "arsh64": (0xC7, 0xCF, False),
}

# V2-only PQR ops: mnemonic -> (imm_op, reg_op)
PQR_OPS: Dict[str, Tuple[int, int]] = {
    "uhmul64": (0x36, 0x3E),
    "udiv32":  (0x46, 0x4E),
    "udiv64":  (0x56, 0x5E),
    "urem32":  (0x66, 0x6E),
    "urem64":  (0x76, 0x7E),
    "lmul32":  (0x86, 0x8E),
    "lmul64":  (0x96, 0x9E),
    "shmul64": (0xB6, 0xBE),
    "sdiv32":  (0xC6, 0xCE),
    "sdiv64":  (0xD6, 0xDE),
    "srem32":  (0xE6, 0xEE),
    "srem64":  (0xF6, 0xFE),
}

# Unary ALU ops
NEG_OPS: Dict[str, int] = {
    "neg32": 0x84,
    "neg64": 0x87,
}

ENDIAN_OPS: Dict[str, Tuple[int, int, bool]] = {
    # mnemonic -> (opcode, imm_bits, is_le)
    "le16": (0xD4, 16, True),
    "le32": (0xD4, 32, True),
    "le64": (0xD4, 64, True),
    "be16": (0xDC, 16, False),
    "be32": (0xDC, 32, False),
    "be64": (0xDC, 64, False),
}

# Memory ops: mnemonic -> (classic_op, moved_v2_op, kind)
# kind: 'ldx' (rd, [rs+off]), 'st' ([rd+off], imm), 'stx' ([rd+off], rs)
MEM_OPS: Dict[str, Tuple[int, int, str]] = {
    "ldxb":  (0x71, 0x2C, "ldx"),
    "ldxh":  (0x69, 0x3C, "ldx"),
    "ldxw":  (0x61, 0x8C, "ldx"),
    "ldxdw": (0x79, 0x9C, "ldx"),

    "stb":   (0x72, 0x27, "st"),
    "sth":   (0x6A, 0x37, "st"),
    "stw":   (0x62, 0x87, "st"),
    "stdw":  (0x7A, 0x97, "st"),

    "stxb":  (0x73, 0x2F, "stx"),
    "stxh":  (0x6B, 0x3F, "stx"),
    "stxw":  (0x63, 0x8F, "stx"),
    "stxdw": (0x7B, 0x9F, "stx"),
}

# 64-bit conditional jumps: mnemonic -> (imm_op, reg_op)
JMP64_OPS: Dict[str, Tuple[int, int]] = {
    "jeq":  (0x15, 0x1D),
    "jgt":  (0x25, 0x2D),
    "jge":  (0x35, 0x3D),
    "jset": (0x45, 0x4D),
    "jne":  (0x55, 0x5D),
    "jsgt": (0x65, 0x6D),
    "jsge": (0x75, 0x7D),
    "jlt":  (0xA5, 0xAD),
    "jle":  (0xB5, 0xBD),
    "jslt": (0xC5, 0xCD),
    "jsle": (0xD5, 0xDD),
}

# 32-bit conditional jumps (V3+): mnemonic -> (imm_op, reg_op)
JMP32_OPS: Dict[str, Tuple[int, int]] = {
    "jeq32":  (0x16, 0x1E),
    "jgt32":  (0x26, 0x2E),
    "jge32":  (0x36, 0x3E),
    "jset32": (0x46, 0x4E),
    "jne32":  (0x56, 0x5E),
    "jsgt32": (0x66, 0x6E),
    "jsge32": (0x76, 0x7E),
    "jlt32":  (0xA6, 0xAE),
    "jle32":  (0xB6, 0xBE),
    "jslt32": (0xC6, 0xCE),
    "jsle32": (0xD6, 0xDE),
}


# ---------------------------------------------------------------------------
# Errors & source location tracking
# ---------------------------------------------------------------------------

class AsmError(Exception):
    def __init__(self, msg: str, loc: str = ""):
        super().__init__(f"{loc}: {msg}" if loc else msg)
        self.loc = loc


# ---------------------------------------------------------------------------
# Safe integer expression evaluator
# ---------------------------------------------------------------------------

_EXPR_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<hex>0[xX][0-9a-fA-F_]+)
      | (?P<bin>0[bB][01_]+)
      | (?P<dec>[0-9]+)
      | (?P<char>'(?:\\.|[^'\\])')
      | (?P<op><<|>>|<=|>=|==|!=|&&|\|\||//|[+\-*/%&|^~()!<>])
      | (?P<ident>[A-Za-z_.][A-Za-z0-9_.]*)
    )
    """,
    re.VERBOSE,
)


def _unescape_char(tok: str) -> int:
    inner = tok[1:-1]
    if inner.startswith("\\"):
        esc = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", "'": "'", '"': '"'}
        return ord(esc.get(inner[1], inner[1]))
    return ord(inner)


def _unescape_string(s: str) -> bytes:
    out = bytearray()
    i = 0
    n = len(s)
    while i < n:
        if s[i] == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "n":
                out.append(10); i += 2
            elif nxt == "r":
                out.append(13); i += 2
            elif nxt == "t":
                out.append(9); i += 2
            elif nxt == "0":
                out.append(0); i += 2
            elif nxt == "\\":
                out.append(92); i += 2
            elif nxt == '"':
                out.append(34); i += 2
            elif nxt == "x" and i + 3 < n:
                out.append(int(s[i + 2 : i + 4], 16)); i += 4
            else:
                out.append(ord(nxt)); i += 2
        else:
            out.extend(s[i].encode("utf-8"))
            i += 1
    return bytes(out)


class _ExprParser:
    """Recursive-descent integer expression parser (no eval())."""

    def __init__(self, expr: str, symbols: Dict[str, int], loc: str):
        self.expr = expr
        self.symbols = symbols
        self.loc = loc
        self.tokens: List[Tuple[str, str]] = []
        pos = 0
        while pos < len(expr):
            if expr[pos].isspace():
                pos += 1
                continue
            m = _EXPR_TOKEN_RE.match(expr, pos)
            if not m:
                raise AsmError(f"Invalid token in expression {expr!r} near {expr[pos:]!r}", loc)
            kind = m.lastgroup
            assert kind is not None
            self.tokens.append((kind, m.group(kind)))
            pos = m.end()
        self.pos = 0

    def peek(self) -> Optional[Tuple[str, str]]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> Tuple[str, str]:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> int:
        val = self._lor()
        if self.pos != len(self.tokens):
            raise AsmError(f"Unexpected trailing tokens in expression {self.expr!r}", self.loc)
        return val

    def _lor(self) -> int:
        val = self._land()
        while (t := self.peek()) == ("op", "||"):
            self.consume()
            rhs = self._land()
            val = int(bool(val) or bool(rhs))
        return val

    def _land(self) -> int:
        val = self._bor()
        while (t := self.peek()) == ("op", "&&"):
            self.consume()
            rhs = self._bor()
            val = int(bool(val) and bool(rhs))
        return val

    def _bor(self) -> int:
        val = self._bxor()
        while self.peek() == ("op", "|"):
            self.consume()
            val |= self._bxor()
        return val

    def _bxor(self) -> int:
        val = self._band()
        while self.peek() == ("op", "^"):
            self.consume()
            val ^= self._band()
        return val

    def _band(self) -> int:
        val = self._cmp()
        while self.peek() == ("op", "&"):
            self.consume()
            val &= self._cmp()
        return val

    def _cmp(self) -> int:
        val = self._shift()
        while (t := self.peek()) is not None and t[0] == "op" and t[1] in ("==", "!=", "<", "<=", ">", ">="):
            op = self.consume()[1]
            rhs = self._shift()
            if op == "==": val = int(val == rhs)
            elif op == "!=": val = int(val != rhs)
            elif op == "<": val = int(val < rhs)
            elif op == "<=": val = int(val <= rhs)
            elif op == ">": val = int(val > rhs)
            elif op == ">=": val = int(val >= rhs)
        return val

    def _shift(self) -> int:
        val = self._add()
        while (t := self.peek()) is not None and t[0] == "op" and t[1] in ("<<", ">>"):
            op = self.consume()[1]
            rhs = self._add()
            val = (val << rhs) if op == "<<" else (val >> rhs)
        return val

    def _add(self) -> int:
        val = self._mul()
        while (t := self.peek()) is not None and t[0] == "op" and t[1] in ("+", "-"):
            op = self.consume()[1]
            rhs = self._mul()
            val = (val + rhs) if op == "+" else (val - rhs)
        return val

    def _mul(self) -> int:
        val = self._unary()
        while (t := self.peek()) is not None and t[0] == "op" and t[1] in ("*", "/", "//", "%"):
            op = self.consume()[1]
            rhs = self._unary()
            if op == "*": val *= rhs
            elif op in ("/", "//"): val //= rhs
            elif op == "%": val %= rhs
        return val

    def _unary(self) -> int:
        t = self.peek()
        if t is not None and t[0] == "op" and t[1] in ("+", "-", "~", "!"):
            op = self.consume()[1]
            v = self._unary()
            if op == "+": return v
            if op == "-": return -v
            if op == "~": return ~v
            if op == "!": return int(not v)
        return self._primary()

    def _primary(self) -> int:
        t = self.peek()
        if t is None:
            raise AsmError(f"Unexpected end of expression {self.expr!r}", self.loc)
        kind, text = self.consume()
        if kind == "hex":
            return int(text.replace("_", ""), 16)
        if kind == "bin":
            return int(text.replace("_", ""), 2)
        if kind == "dec":
            return int(text, 10)
        if kind == "char":
            return _unescape_char(text)
        if kind == "op" and text == "(":
            val = self._lor()
            if self.peek() != ("op", ")"):
                raise AsmError(f"Unclosed '(' in expression {self.expr!r}", self.loc)
            self.consume()
            return val
        if kind == "ident":
            # Built-in helper functions: lo32(x), hi32(x)
            if text in ("lo32", "hi32") and self.peek() == ("op", "("):
                self.consume()
                arg = self._lor()
                if self.peek() != ("op", ")"):
                    raise AsmError(f"Expected ')' after {text}(...)", self.loc)
                self.consume()
                return (arg & 0xFFFFFFFF) if text == "lo32" else ((arg >> 32) & 0xFFFFFFFF)
            if text not in self.symbols:
                raise AsmError(f"Undefined symbol {text!r} in expression {self.expr!r}", self.loc)
            return self.symbols[text]
        raise AsmError(f"Unexpected token {text!r} in expression {self.expr!r}", self.loc)


def eval_expr(expr: str, symbols: Dict[str, int], loc: str) -> int:
    return _ExprParser(expr.strip(), symbols, loc).parse()


# ---------------------------------------------------------------------------
# Line / operand parsing helpers
# ---------------------------------------------------------------------------

def strip_comment(line: str) -> str:
    in_str = False
    in_chr = False
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\" and (in_str or in_chr):
            esc = True
            continue
        if ch == '"' and not in_chr:
            in_str = not in_str
        elif ch == "'" and not in_str:
            in_chr = not in_chr
        elif not in_str and not in_chr and ch in (";", "#"):
            return line[:i]
    return line


def split_args(s: str) -> List[str]:
    args: List[str] = []
    cur: List[str] = []
    in_str = False
    in_chr = False
    esc = False
    depth = 0
    for ch in s:
        if esc:
            cur.append(ch); esc = False; continue
        if ch == "\\" and (in_str or in_chr):
            cur.append(ch); esc = True; continue
        if ch == '"' and not in_chr:
            in_str = not in_str; cur.append(ch)
        elif ch == "'" and not in_str:
            in_chr = not in_chr; cur.append(ch)
        elif not in_str and not in_chr:
            if ch in "([":
                depth += 1; cur.append(ch)
            elif ch in ")]":
                depth -= 1; cur.append(ch)
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def parse_reg(tok: str, loc: str) -> int:
    t = tok.strip().lower()
    if t not in REGS:
        raise AsmError(f"Expected register r0..r10, got {tok!r}", loc)
    return REGS[t]


def is_reg(tok: str) -> bool:
    return tok.strip().lower() in REGS


_MEM_RE = re.compile(r"^\[\s*([rR]\d+)\s*(?:([+-])\s*(.+?))?\s*\]$")


def parse_mem(tok: str, symbols: Dict[str, int], loc: str) -> Tuple[int, int]:
    m = _MEM_RE.match(tok.strip())
    if not m:
        raise AsmError(f"Invalid memory operand {tok!r} (expected [rN] or [rN+off] or [rN-off])", loc)
    reg = parse_reg(m.group(1), loc)
    sign = m.group(2)
    off_expr = m.group(3)
    if off_expr is None:
        off = 0
    else:
        val = eval_expr(off_expr, symbols, loc)
        off = -val if sign == "-" else val
    if not (-32768 <= off <= 32767):
        raise AsmError(f"Memory offset {off} out of signed 16-bit range", loc)
    return reg, off


def check_i32_or_u32(val: int, loc: str) -> int:
    if not (-0x80000000 <= val <= 0xFFFFFFFF):
        raise AsmError(f"Immediate {val:#x} out of 32-bit range", loc)
    return val & 0xFFFFFFFF


def encode_insn(op: int, dst: int, src: int, off: int, imm: int) -> bytes:
    if not (-32768 <= off <= 32767):
        raise ValueError(f"Offset {off} out of int16 range")
    return struct.pack("<BBhI", op & 0xFF, ((src & 0xF) << 4) | (dst & 0xF), off, imm & 0xFFFFFFFF)


# ---------------------------------------------------------------------------
# Preprocessor (.include, .if/.elif/.else/.endif, .macro/.endm, .equ)
# ---------------------------------------------------------------------------

@dataclass
class MacroDef:
    params: List[str]
    body: List[Tuple[str, str]]  # (line_text, loc)


@dataclass
class Statement:
    kind: str  # 'insn', 'data', 'align'
    loc: str
    section: str
    op: str
    args: List[str]
    pc: int = 0       # for .text
    offset: int = 0   # for .rodata
    slots: int = 1    # for .text (1 or 2)


class Assembler:
    def __init__(self, version: int, include_dirs: Optional[Sequence[Path]] = None):
        self.feat = SbpfFeatures.for_version(version)
        self.include_dirs = [Path(d) for d in (include_dirs or [])]
        self.equs: Dict[str, int] = dict(self.feat.constants())
        self.macros: Dict[str, MacroDef] = {}
        self.macro_counter: int = 0

        self.text_stmts: List[Statement] = []
        self.rodata_stmts: List[Statement] = []
        self.text_labels: Dict[str, int] = {}    # label -> pc (instruction index)
        self.rodata_labels: Dict[str, int] = {}  # label -> byte offset in .rodata
        self.entry_label: Optional[str] = None
        self.syscalls_used: List[str] = []       # unique syscall names in order

    # -- Preprocessing -------------------------------------------------------

    def _preprocess_lines(
        self,
        lines: Sequence[Tuple[str, str]],
        base_dir: Path,
        out: List[Tuple[str, str]],
    ) -> None:
        # Conditional stack entries: [parent_active, this_active, any_branch_taken]
        cond_stack: List[List[bool]] = []
        i = 0
        n = len(lines)

        def is_active() -> bool:
            return all(frame[1] for frame in cond_stack)

        while i < n:
            raw, loc = lines[i]
            i += 1
            text = strip_comment(raw).strip()
            if not text:
                continue

            parts = text.split(None, 1)
            head = parts[0].lower()
            rest = parts[1].strip() if len(parts) > 1 else ""

            # Conditional directives (always processed even when inactive)
            if head == ".if":
                parent = is_active()
                taken = bool(eval_expr(rest, self.equs, loc)) if parent else False
                cond_stack.append([parent, taken, taken])
                continue
            if head == ".elif":
                if not cond_stack:
                    raise AsmError(".elif without .if", loc)
                frame = cond_stack[-1]
                if frame[0] and not frame[2]:
                    taken = bool(eval_expr(rest, self.equs, loc))
                    frame[1] = taken
                    frame[2] = taken
                else:
                    frame[1] = False
                continue
            if head == ".else":
                if not cond_stack:
                    raise AsmError(".else without .if", loc)
                frame = cond_stack[-1]
                frame[1] = frame[0] and not frame[2]
                frame[2] = True
                continue
            if head == ".endif":
                if not cond_stack:
                    raise AsmError(".endif without .if", loc)
                cond_stack.pop()
                continue

            if not is_active():
                continue

            # Macro definition
            if head == ".macro":
                m_parts = rest.split(None, 1)
                if not m_parts:
                    raise AsmError(".macro requires a name", loc)
                m_name = m_parts[0].lower()
                m_params = [p.strip() for p in split_args(m_parts[1])] if len(m_parts) > 1 else []
                body: List[Tuple[str, str]] = []
                depth = 1
                while i < n:
                    b_raw, b_loc = lines[i]
                    i += 1
                    b_strip = strip_comment(b_raw).strip()
                    b_head = b_strip.split(None, 1)[0].lower() if b_strip else ""
                    if b_head == ".macro":
                        depth += 1
                    elif b_head == ".endm":
                        depth -= 1
                        if depth == 0:
                            break
                    body.append((b_raw, b_loc))
                else:
                    raise AsmError(f"Unterminated .macro {m_name}", loc)
                self.macros[m_name] = MacroDef(params=m_params, body=body)
                continue

            # Include directive
            if head == ".include":
                if not (len(rest) >= 2 and rest[0] == '"' and rest[-1] == '"'):
                    raise AsmError('.include expects a quoted path, e.g. .include "foo.s"', loc)
                rel = rest[1:-1]
                cand = base_dir / rel
                if not cand.exists():
                    for inc_d in self.include_dirs:
                        if (inc_d / rel).exists():
                            cand = inc_d / rel
                            break
                if not cand.exists():
                    raise AsmError(f"Included file not found: {rel}", loc)
                inc_lines = [
                    (ln, f"{cand}:{idx + 1}")
                    for idx, ln in enumerate(cand.read_text(encoding="utf-8").splitlines())
                ]
                self._preprocess_lines(inc_lines, cand.parent, out)
                continue

            # .equ evaluated eagerly so .if can reference constants!
            if head == ".equ":
                eq_args = split_args(rest)
                if len(eq_args) != 2:
                    raise AsmError(".equ expects NAME, expr", loc)
                self.equs[eq_args[0]] = eval_expr(eq_args[1], self.equs, loc)
                continue

            # Macro invocation (may follow a label on the same line? handle label first)
            while True:
                m_lbl = re.match(r"^([A-Za-z_.][A-Za-z0-9_.]*):(.*)$", text)
                if not m_lbl:
                    break
                out.append((m_lbl.group(1) + ":", loc))
                text = m_lbl.group(2).strip()
            if not text:
                continue

            parts = text.split(None, 1)
            head = parts[0].lower()
            rest = parts[1].strip() if len(parts) > 1 else ""

            if head in self.macros:
                mdef = self.macros[head]
                call_args = split_args(rest) if rest else []
                if len(call_args) != len(mdef.params):
                    raise AsmError(
                        f"Macro {head} expects {len(mdef.params)} args ({mdef.params}), got {len(call_args)}",
                        loc,
                    )
                self.macro_counter += 1
                uid = str(self.macro_counter)
                sub_map = dict(zip(mdef.params, call_args))
                expanded: List[Tuple[str, str]] = []
                for b_raw, b_loc in mdef.body:
                    b_line = b_raw.replace(r"\@", uid)
                    # Replace longest parameter names first to avoid prefix clobbering
                    for pname in sorted(sub_map.keys(), key=len, reverse=True):
                        b_line = b_line.replace("\\" + pname, sub_map[pname])
                    expanded.append((b_line, f"{loc} -> {b_loc}"))
                self._preprocess_lines(expanded, base_dir, out)
                continue

            out.append((text, loc))

        if cond_stack:
            raise AsmError("Unterminated .if block", lines[-1][1] if lines else "")

    # -- Pass 1: Layout & label collection -----------------------------------

    def _pass1(self, lines: Sequence[Tuple[str, str]]) -> None:
        section = ".text"
        cur_pc = 0
        cur_ro = 0
        seen_syscalls: set[str] = set()

        for text, loc in lines:
            if text.endswith(":"):
                lbl = text[:-1].strip()
                if lbl in self.text_labels or lbl in self.rodata_labels or lbl in self.equs:
                    raise AsmError(f"Duplicate label/symbol: {lbl!r}", loc)
                if section == ".text":
                    self.text_labels[lbl] = cur_pc
                else:
                    self.rodata_labels[lbl] = cur_ro
                continue

            parts = text.split(None, 1)
            op = parts[0].lower()
            rest = parts[1].strip() if len(parts) > 1 else ""

            if op == ".text":
                section = ".text"
                continue
            if op == ".rodata":
                section = ".rodata"
                continue
            if op in (".globl", ".global", ".entry"):
                if op == ".entry" or self.entry_label is None:
                    self.entry_label = rest.strip()
                continue

            if section == ".rodata":
                if op == ".align":
                    align = eval_expr(rest, self.equs, loc)
                    if align <= 0 or (align & (align - 1)) != 0:
                        raise AsmError(f".align requires power of 2, got {align}", loc)
                    pad = (-cur_ro) % align
                    if pad:
                        self.rodata_stmts.append(Statement("align", loc, section, ".zero", [str(pad)], offset=cur_ro))
                        cur_ro += pad
                elif op in (".byte", ".half", ".short", ".word", ".long", ".quad"):
                    items = split_args(rest)
                    sz = {".byte": 1, ".half": 2, ".short": 2, ".word": 4, ".long": 4, ".quad": 8}[op]
                    self.rodata_stmts.append(Statement("data", loc, section, op, items, offset=cur_ro))
                    cur_ro += sz * len(items)
                elif op in (".ascii", ".asciz", ".string"):
                    if not (len(rest) >= 2 and rest[0] == '"' and rest[-1] == '"'):
                        raise AsmError(f"{op} requires a double-quoted string", loc)
                    raw_b = _unescape_string(rest[1:-1])
                    if op in (".asciz", ".string"):
                        raw_b += b"\x00"
                    self.rodata_stmts.append(Statement("data", loc, section, ".raw", [raw_b.hex()], offset=cur_ro))
                    cur_ro += len(raw_b)
                elif op in (".zero", ".space"):
                    cnt = eval_expr(rest, self.equs, loc)
                    if cnt < 0:
                        raise AsmError(f"{op} size must be >= 0", loc)
                    self.rodata_stmts.append(Statement("data", loc, section, ".zero", [str(cnt)], offset=cur_ro))
                    cur_ro += cnt
                else:
                    raise AsmError(f"Unknown directive in .rodata: {op!r}", loc)
                continue

            # .text instructions
            args = split_args(rest) if rest else []
            if op == "lddw":
                slots = 2
            elif op == ".insn":
                slots = 1
            else:
                slots = 1

            if op == "syscall":
                if len(args) != 1:
                    raise AsmError("syscall expects 1 argument (syscall name)", loc)
                sname = args[0].strip().strip('"')
                if sname not in seen_syscalls:
                    seen_syscalls.add(sname)
                    self.syscalls_used.append(sname)

            self.text_stmts.append(Statement("insn", loc, section, op, args, pc=cur_pc, slots=slots))
            cur_pc += slots

        self.text_cnt = cur_pc
        self.rodata_raw_sz = cur_ro

    # -- Pass 2: Encoding + ELF64 construction -------------------------------

    def assemble(self, src_text: str, filename: str = "<stdin>", base_dir: Optional[Path] = None) -> bytes:
        raw_lines = [(ln, f"{filename}:{idx + 1}") for idx, ln in enumerate(src_text.splitlines())]
        preprocessed: List[Tuple[str, str]] = []
        self._preprocess_lines(raw_lines, base_dir or Path.cwd(), preprocessed)
        self._pass1(preprocessed)

        if self.text_cnt == 0:
            raise AsmError("Empty .text section")

        entry_pc = 0
        if self.entry_label is not None:
            if self.entry_label not in self.text_labels:
                raise AsmError(f"Entrypoint label {self.entry_label!r} not found in .text")
            entry_pc = self.text_labels[self.entry_label]
        elif "entrypoint" in self.text_labels:
            entry_pc = self.text_labels["entrypoint"]

        if self.feat.strict_elf:
            return self._build_strict_elf(entry_pc)
        return self._build_lenient_elf(entry_pc)

    def _encode_rodata(self, symbols: Dict[str, int]) -> bytes:
        buf = bytearray()
        for st in self.rodata_stmts:
            if st.op == ".raw":
                buf.extend(bytes.fromhex(st.args[0]))
            elif st.op == ".zero":
                buf.extend(b"\x00" * int(st.args[0]))
            elif st.op == ".byte":
                for a in st.args:
                    buf.append(eval_expr(a, symbols, st.loc) & 0xFF)
            elif st.op in (".half", ".short"):
                for a in st.args:
                    buf.extend(struct.pack("<H", eval_expr(a, symbols, st.loc) & 0xFFFF))
            elif st.op in (".word", ".long"):
                for a in st.args:
                    buf.extend(struct.pack("<I", eval_expr(a, symbols, st.loc) & 0xFFFFFFFF))
            elif st.op == ".quad":
                for a in st.args:
                    buf.extend(struct.pack("<Q", eval_expr(a, symbols, st.loc) & 0xFFFFFFFFFFFFFFFF))
        return bytes(buf)

    def _encode_text(
        self,
        symbols: Dict[str, int],
        syscall_relocs: List[Tuple[int, str]],
    ) -> bytes:
        out = bytearray()
        for st in self.text_stmts:
            op = st.op
            args = st.args
            loc = st.loc
            pc = st.pc

            # Raw escape hatch: .insn opcode, dst, src, off, imm
            if op == ".insn":
                if len(args) != 5:
                    raise AsmError(".insn expects 5 arguments: opcode, dst, src, off, imm", loc)
                raw_op = eval_expr(args[0], symbols, loc)
                dst = eval_expr(args[1], symbols, loc)
                src = eval_expr(args[2], symbols, loc)
                off = eval_expr(args[3], symbols, loc)
                imm = eval_expr(args[4], symbols, loc)
                out.extend(encode_insn(raw_op, dst, src, off, imm))
                continue

            # Exit
            if op == "exit":
                if args:
                    raise AsmError("exit takes no arguments", loc)
                out.extend(encode_insn(0x95, 0, 0, 0, 0))
                continue

            # Unconditional jump
            if op == "ja":
                if len(args) != 1:
                    raise AsmError("ja expects 1 argument (label or relative offset)", loc)
                off = self._resolve_branch_off(args[0], pc, symbols, loc)
                out.extend(encode_insn(0x05, 0, 0, off, 0))
                continue

            # Internal BPF-to-BPF call
            if op == "call":
                if len(args) != 1:
                    raise AsmError("call expects 1 argument (target label)", loc)
                target = args[0].strip()
                if target not in self.text_labels:
                    raise AsmError(f"call target label {target!r} not found in .text", loc)
                rel_pc = self.text_labels[target] - pc - 1
                if self.feat.static_syscalls:
                    # SBPF V3+: src=1 means PC-relative internal call
                    out.extend(encode_insn(0x85, 0, 1, 0, rel_pc & 0xFFFFFFFF))
                else:
                    # SBPF V0-V2: src=0, imm=rel_pc (loader hashes & registers calldest)
                    if (rel_pc & 0xFFFFFFFF) == 0xFFFFFFFF:
                        raise AsmError("Relative call offset -1 collides with syscall reloc sentinel in V0-V2", loc)
                    out.extend(encode_insn(0x85, 0, 0, 0, rel_pc & 0xFFFFFFFF))
                continue

            # Syscall
            if op == "syscall":
                sname = args[0].strip().strip('"')
                if self.feat.static_syscalls:
                    h = murmur3_32(sname.encode("utf-8"))
                    out.extend(encode_insn(0x85, 0, 0, 0, h))
                else:
                    syscall_relocs.append((pc, sname))
                    out.extend(encode_insn(0x85, 0, 0, 0, 0xFFFFFFFF))
                continue

            # Indirect call (callx)
            if op == "callx":
                if len(args) != 1:
                    raise AsmError("callx expects 1 register argument", loc)
                reg = parse_reg(args[0], loc)
                if reg > 9:
                    raise AsmError("callx register must be r0..r9", loc)
                if self.feat.callx_uses_src:
                    out.extend(encode_insn(0x8D, 0, reg, 0, 0))
                elif self.feat.callx_uses_dst:
                    out.extend(encode_insn(0x8D, reg, 0, 0, 0))
                else:
                    out.extend(encode_insn(0x8D, 0, 0, 0, reg))
                continue

            # LDDW (v0/v1/v3: 2-slot 0x18 LDDW; v2: lowered to mov32 + hor64)
            if op == "lddw":
                if len(args) != 2:
                    raise AsmError(f"{op} expects dst, imm64/label", loc)
                dst = parse_reg(args[0], loc)
                val = eval_expr(args[1], symbols, loc) & 0xFFFFFFFFFFFFFFFF
                lo = val & 0xFFFFFFFF
                hi = (val >> 32) & 0xFFFFFFFF
                if self.feat.disable_lddw:
                    # V2: mov32 rd, lo32 ; hor64 rd, hi32 (always 2 slots)
                    out.extend(encode_insn(0xB4, dst, 0, 0, lo))
                    out.extend(encode_insn(0xF7, dst, 0, 0, hi))
                else:
                    out.extend(encode_insn(0x18, dst, 0, 0, lo))
                    out.extend(encode_insn(0x00, 0, 0, 0, hi))
                continue

            # HOR64 (v2 only)
            if op == "hor64":
                if not self.feat.disable_lddw:
                    raise AsmError("hor64 is only valid in sBPF v2", loc)
                if len(args) != 2:
                    raise AsmError("hor64 expects dst, imm32", loc)
                dst = parse_reg(args[0], loc)
                imm = check_i32_or_u32(eval_expr(args[1], symbols, loc), loc)
                out.extend(encode_insn(0xF7, dst, 0, 0, imm))
                continue

            # Unary NEG
            if op in NEG_OPS:
                if self.feat.disable_neg:
                    raise AsmError(f"{op} is disabled in sBPF v2", loc)
                if len(args) != 1:
                    raise AsmError(f"{op} expects 1 register argument", loc)
                dst = parse_reg(args[0], loc)
                out.extend(encode_insn(NEG_OPS[op], dst, 0, 0, 0))
                continue

            # Endianness conversion
            if op in ENDIAN_OPS:
                eop, ebits, is_le = ENDIAN_OPS[op]
                if is_le and self.feat.disable_le:
                    raise AsmError(f"{op} is disabled in sBPF v2", loc)
                if len(args) != 1:
                    raise AsmError(f"{op} expects 1 register argument", loc)
                dst = parse_reg(args[0], loc)
                out.extend(encode_insn(eop, dst, 0, 0, ebits))
                continue

            # Standard ALU32 / ALU64
            if op in ALU_OPS:
                imm_op, reg_op, v2_forbid = ALU_OPS[op]
                if v2_forbid and self.feat.enable_pqr:
                    raise AsmError(f"{op} is disabled in sBPF v2 (use PQR ops)", loc)
                if len(args) != 2:
                    raise AsmError(f"{op} expects 2 operands", loc)
                dst = parse_reg(args[0], loc)
                if is_reg(args[1]):
                    src = parse_reg(args[1], loc)
                    out.extend(encode_insn(reg_op, dst, src, 0, 0))
                else:
                    imm = check_i32_or_u32(eval_expr(args[1], symbols, loc), loc)
                    out.extend(encode_insn(imm_op, dst, 0, 0, imm))
                continue

            # V2 PQR ops
            if op in PQR_OPS:
                if not self.feat.enable_pqr:
                    raise AsmError(f"{op} is only valid in sBPF v2", loc)
                imm_op, reg_op = PQR_OPS[op]
                if len(args) != 2:
                    raise AsmError(f"{op} expects 2 operands", loc)
                dst = parse_reg(args[0], loc)
                if is_reg(args[1]):
                    src = parse_reg(args[1], loc)
                    out.extend(encode_insn(reg_op, dst, src, 0, 0))
                else:
                    imm = check_i32_or_u32(eval_expr(args[1], symbols, loc), loc)
                    out.extend(encode_insn(imm_op, dst, 0, 0, imm))
                continue

            # Memory ops (auto-select classic vs moved v2 opcode!)
            if op in MEM_OPS:
                classic_op, moved_op, kind = MEM_OPS[op]
                mop = moved_op if self.feat.move_mem_classes else classic_op
                if len(args) != 2:
                    raise AsmError(f"{op} expects 2 operands", loc)
                if kind == "ldx":
                    dst = parse_reg(args[0], loc)
                    src, off = parse_mem(args[1], symbols, loc)
                    out.extend(encode_insn(mop, dst, src, off, 0))
                elif kind == "st":
                    dst, off = parse_mem(args[0], symbols, loc)
                    imm = check_i32_or_u32(eval_expr(args[1], symbols, loc), loc)
                    out.extend(encode_insn(mop, dst, 0, off, imm))
                elif kind == "stx":
                    dst, off = parse_mem(args[0], symbols, loc)
                    src = parse_reg(args[1], loc)
                    out.extend(encode_insn(mop, dst, src, off, 0))
                continue

            # Conditional jumps (JMP64 and V3 JMP32)
            if op in JMP64_OPS or op in JMP32_OPS:
                if op in JMP32_OPS:
                    if not self.feat.enable_jmp32:
                        raise AsmError(f"{op} is only valid in sBPF v3+", loc)
                    imm_op, reg_op = JMP32_OPS[op]
                else:
                    imm_op, reg_op = JMP64_OPS[op]
                if len(args) != 3:
                    raise AsmError(f"{op} expects 3 operands: dst, src/imm, label", loc)
                dst = parse_reg(args[0], loc)
                off = self._resolve_branch_off(args[2], pc, symbols, loc)
                if is_reg(args[1]):
                    src = parse_reg(args[1], loc)
                    out.extend(encode_insn(reg_op, dst, src, off, 0))
                else:
                    imm = check_i32_or_u32(eval_expr(args[1], symbols, loc), loc)
                    out.extend(encode_insn(imm_op, dst, 0, off, imm))
                continue

            raise AsmError(f"Unknown instruction: {op!r}", loc)

        return bytes(out)

    def _resolve_branch_off(self, target_str: str, pc: int, symbols: Dict[str, int], loc: str) -> int:
        t = target_str.strip()
        if t in self.text_labels:
            off = self.text_labels[t] - pc - 1
        else:
            off = eval_expr(t, symbols, loc)
        if not (-32768 <= off <= 32767):
            raise AsmError(f"Branch target {target_str!r} offset {off} out of signed 16-bit range", loc)
        return off

    # -- ELF64 strict builder (SBPF V3+) -------------------------------------

    def _build_strict_elf(self, entry_pc: int) -> bytes:
        EHDR_SZ = 64
        PHDR_SZ = 56
        PF_X = 1
        PF_R = 4
        PT_LOAD = 1
        EM_BPF = 247
        ET_DYN = 3
        MM_RODATA = 0x0
        MM_BYTECODE = 0x100000000

        rodata_aligned_sz = (self.rodata_raw_sz + 7) & ~7
        has_rodata = rodata_aligned_sz > 0
        phnum = 2 if has_rodata else 1

        # Build symbol table with exact VM virtual addresses
        symbols: Dict[str, int] = dict(self.equs)
        for lbl, ro_off in self.rodata_labels.items():
            symbols[lbl] = MM_RODATA + ro_off
        for lbl, pc in self.text_labels.items():
            symbols[lbl] = MM_BYTECODE + pc * 8

        rodata = self._encode_rodata(symbols)
        if len(rodata) < rodata_aligned_sz:
            rodata += b"\x00" * (rodata_aligned_sz - len(rodata))
        text = self._encode_text(symbols, [])
        assert len(text) == self.text_cnt * 8

        phdr_end = EHDR_SZ + phnum * PHDR_SZ
        assert phdr_end % 8 == 0

        e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), 2, 1, 1, 0]) + b"\x00" * 8
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            e_ident,
            ET_DYN,
            EM_BPF,
            1,                       # e_version
            MM_BYTECODE + entry_pc * 8,
            EHDR_SZ,                 # e_phoff
            0,                       # e_shoff
            self.feat.version,       # e_flags
            EHDR_SZ,
            PHDR_SZ,
            phnum,
            0,                       # e_shentsize
            0,                       # e_shnum
            0,                       # e_shstrndx
        )

        phdrs = bytearray()
        cur_off = phdr_end
        if has_rodata:
            phdrs.extend(struct.pack(
                "<IIQQQQQQ",
                PT_LOAD, PF_R, cur_off, MM_RODATA, MM_RODATA,
                len(rodata), len(rodata), 8,
            ))
            cur_off += len(rodata)

        phdrs.extend(struct.pack(
            "<IIQQQQQQ",
            PT_LOAD, PF_X, cur_off, MM_BYTECODE, MM_BYTECODE,
            len(text), len(text), 8,
        ))

        return ehdr + bytes(phdrs) + rodata + text

    # -- ELF64 lenient builder (SBPF V0, V1, V2) -----------------------------

    def _build_lenient_elf(self, entry_pc: int) -> bytes:
        EHDR_SZ = 64
        PHDR_SZ = 56
        SHDR_SZ = 64
        SYM_SZ = 24
        REL_SZ = 16
        DYN_SZ = 16

        PT_LOAD = 1
        PT_DYNAMIC = 2
        PF_X, PF_W, PF_R = 1, 2, 4
        EM_BPF = 247
        ET_DYN = 3

        SHT_NULL = 0
        SHT_PROGBITS = 1
        SHT_STRTAB = 3
        SHT_DYNAMIC = 6
        SHT_REL = 9
        SHT_DYNSYM = 11

        SHF_WRITE = 1
        SHF_ALLOC = 2
        SHF_EXECINSTR = 4

        DT_NULL = 0
        DT_SYMTAB = 6
        DT_REL = 17
        DT_RELSZ = 18
        DT_RELENT = 19

        R_BPF_64_32 = 10
        MM_PROG = 0x100000000

        def align8(x: int) -> int:
            return (x + 7) & ~7

        has_syscalls = len(self.syscalls_used) > 0
        has_rodata = self.rodata_raw_sz > 0

        phnum = 2 if has_syscalls else 1
        phdr_off = EHDR_SZ
        text_off = align8(phdr_off + phnum * PHDR_SZ)
        text_sz = self.text_cnt * 8
        rodata_off = align8(text_off + text_sz)

        # Build symbol table with exact VM virtual addresses (0x1_0000_0000 + file_off)
        symbols: Dict[str, int] = dict(self.equs)
        for lbl, ro_off in self.rodata_labels.items():
            symbols[lbl] = MM_PROG + rodata_off + ro_off
        for lbl, pc in self.text_labels.items():
            symbols[lbl] = MM_PROG + text_off + pc * 8

        rodata = self._encode_rodata(symbols)
        assert len(rodata) == self.rodata_raw_sz

        syscall_relocs: List[Tuple[int, str]] = []
        text = self._encode_text(symbols, syscall_relocs)
        assert len(text) == text_sz

        ro_end = rodata_off + len(rodata) if has_rodata else text_off + text_sz

        # Build .dynstr, .dynsym, .rel.dyn, .dynamic if syscalls exist
        dynstr = bytearray(b"\x00")
        sym_name_offs: Dict[str, int] = {}
        sym_indices: Dict[str, int] = {}
        for idx, sname in enumerate(self.syscalls_used, start=1):
            sym_name_offs[sname] = len(dynstr)
            sym_indices[sname] = idx
            dynstr.extend(sname.encode("utf-8") + b"\x00")

        dynsym = bytearray(b"\x00" * SYM_SZ)  # STN_UNDEF
        for sname in self.syscalls_used:
            # Elf64_Sym: st_name(I), st_info(B), st_other(B), st_shndx(H), st_value(Q), st_size(Q)
            # STB_GLOBAL (1) << 4 | STT_NOTYPE (0) = 0x10; st_value = 0 -> loader resolves as syscall!
            dynsym.extend(struct.pack("<IBBHQQ", sym_name_offs[sname], 0x10, 0, 0, 0, 0))

        reldyn = bytearray()
        for pc, sname in syscall_relocs:
            r_offset = text_off + pc * 8
            r_info = (sym_indices[sname] << 32) | R_BPF_64_32
            reldyn.extend(struct.pack("<QQ", r_offset, r_info))

        # Section name string table
        shstrtab = bytearray(b"\x00")
        shstr_offs: Dict[str, int] = {}

        def add_shname(name: str) -> int:
            if name not in shstr_offs:
                shstr_offs[name] = len(shstrtab)
                shstrtab.extend(name.encode("ascii") + b"\x00")
            return shstr_offs[name]

        # Lay out file contents sequentially (strict ascending offsets, 8-byte aligned)
        body = bytearray()

        def pad_to(target: int) -> None:
            if len(body) < target:
                body.extend(b"\x00" * (target - len(body)))

        # Reserve header + phdrs placeholder
        body.extend(b"\x00" * text_off)
        body.extend(text)

        if has_rodata:
            pad_to(rodata_off)
            body.extend(rodata)

        sections: List[Tuple[str, int, int, int, int, int, int, int, int, int]] = []
        # Tuple: (name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize)
        sections.append(("", SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0))
        sections.append((".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_off, text_off, text_sz, 0, 0, 8, 0))
        if has_rodata:
            sections.append((".rodata", SHT_PROGBITS, SHF_ALLOC, rodata_off, rodata_off, len(rodata), 0, 0, 1, 0))

        dyn_off = 0
        dyn_sz = 0
        if has_syscalls:
            # Place .dynsym, .dynstr, .rel.dyn, .dynamic in order
            dynsym_off = align8(len(body))
            pad_to(dynsym_off)
            body.extend(dynsym)

            dynstr_off = len(body)
            body.extend(dynstr)

            reldyn_off = align8(len(body))
            pad_to(reldyn_off)
            body.extend(reldyn)

            dyn_off = align8(len(body))
            pad_to(dyn_off)
            dyn_entries = [
                (DT_SYMTAB, dynsym_off),
                (DT_REL, reldyn_off),
                (DT_RELSZ, len(reldyn)),
                (DT_RELENT, REL_SZ),
                (DT_NULL, 0),
            ]
            dyn_bytes = b"".join(struct.pack("<QQ", tag, val) for tag, val in dyn_entries)
            dyn_sz = len(dyn_bytes)
            body.extend(dyn_bytes)

            shndx_dynsym = len(sections)
            shndx_dynstr = shndx_dynsym + 1
            sections.append((".dynsym", SHT_DYNSYM, SHF_ALLOC, dynsym_off, dynsym_off, len(dynsym), shndx_dynstr, 1, 8, SYM_SZ))
            sections.append((".dynstr", SHT_STRTAB, SHF_ALLOC, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0))
            sections.append((".rel.dyn", SHT_REL, SHF_ALLOC, reldyn_off, reldyn_off, len(reldyn), shndx_dynsym, 0, 8, REL_SZ))
            sections.append((".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, dyn_off, dyn_off, dyn_sz, shndx_dynstr, 0, 8, DYN_SZ))

        # Register all section names including .shstrtab
        for s in sections:
            if s[0]:
                add_shname(s[0])
        add_shname(".shstrtab")

        shstrtab_off = len(body)
        body.extend(shstrtab)
        shstrndx = len(sections)
        sections.append((".shstrtab", SHT_STRTAB, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0))

        shoff = align8(len(body))
        pad_to(shoff)
        for name, stype, sflags, saddr, soff, ssz, slink, sinfo, salign, sentsz in sections:
            sh_name = shstr_offs[name] if name else 0
            body.extend(struct.pack(
                "<IIQQQQIIQQ",
                sh_name, stype, sflags, saddr, soff, ssz, slink, sinfo, salign, sentsz,
            ))

        # Write ELF header
        e_ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), 2, 1, 1, 0]) + b"\x00" * 8
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            e_ident,
            ET_DYN,
            EM_BPF,
            1,
            text_off + entry_pc * 8,
            phdr_off,
            shoff,
            self.feat.version,
            EHDR_SZ,
            PHDR_SZ,
            phnum,
            SHDR_SZ,
            len(sections),
            shstrndx,
        )
        body[0:EHDR_SZ] = ehdr

        # Write program headers
        phdrs = bytearray()
        # PT_LOAD covers [.text .. ro_end)
        load_sz = ro_end - text_off
        phdrs.extend(struct.pack(
            "<IIQQQQQQ",
            PT_LOAD, PF_R | PF_X, text_off, text_off, text_off, load_sz, load_sz, 8,
        ))
        if has_syscalls:
            phdrs.extend(struct.pack(
                "<IIQQQQQQ",
                PT_DYNAMIC, PF_R | PF_W, dyn_off, dyn_off, dyn_off, dyn_sz, dyn_sz, 8,
            ))
        body[phdr_off : phdr_off + len(phdrs)] = phdrs

        return bytes(body)


def assemble_file(path: Path, version: int, include_dirs: Optional[Sequence[Path]] = None) -> bytes:
    asm = Assembler(version=version, include_dirs=include_dirs)
    return asm.assemble(path.read_text(encoding="utf-8"), filename=str(path), base_dir=path.parent)


def assemble_source(src: str, version: int, base_dir: Optional[Path] = None) -> bytes:
    asm = Assembler(version=version)
    return asm.assemble(src, filename="<string>", base_dir=base_dir)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Dep-free Python sBPF assembler -> ELF64 (.so)")
    ap.add_argument("input", type=Path, help="Input sBPF assembly file (.s)")
    ap.add_argument("-o", "--output", type=Path, required=True, help="Output ELF64 file (.so)")
    ap.add_argument("-v", "--version", type=int, choices=[0, 1, 2, 3, 4], default=0, help="sBPF version (0..4)")
    ap.add_argument("-I", "--include", type=Path, action="append", default=[], help="Include search directory")
    args = ap.parse_args(argv)

    try:
        elf = assemble_file(args.input, version=args.version, include_dirs=args.include)
    except AsmError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(elf)
    return 0


if __name__ == "__main__":
    sys.exit(main())
