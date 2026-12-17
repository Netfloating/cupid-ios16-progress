#!/usr/bin/env python3
"""Minimal ARM64 decoder + register tracer used to recover OSMetaClass ctor args."""
import struct

REG = lambda n: 'sp' if n == 31 else f'x{n}'
WREG = lambda n: 'wzr' if n == 31 else f'w{n}'


def sext(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def adrp_val(pc, w):
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7ffff
    imm = sext((immhi << 2) | immlo, 21)
    return ((pc & ~0xfff) + (imm << 12)) & 0xffffffffffffffff


def bl_target(pc, w):
    return (pc + sext(w & 0x3ffffff, 26) * 4) & 0xffffffffffffffff


def b_target(pc, w):
    return (pc + sext(w & 0x3ffffff, 26) * 4) & 0xffffffffffffffff


def is_adrp(w):
    return (w & 0x9F000000) == 0x90000000


def is_add_imm(w):
    return (w & 0x7F800000) in (0x11000000,) or (w & 0xFF800000) == 0x91000000


def is_bl(w):
    return (w & 0xFC000000) == 0x94000000


def is_b(w):
    return (w & 0xFC000000) == 0x14000000


def is_movz(w):
    return (w & 0x7F800000) == 0x52800000


def is_movk(w):
    return (w & 0x7F800000) == 0x72800000


def is_ldr_uoff(w):
    return (w & 0xFFC00000) in (0xF9400000, 0xB9400000)


def is_str_uoff(w):
    return (w & 0xFFC00000) in (0xF9000000, 0xB9000000)


def is_mov_reg(w):
    return (w & 0xFFE0FFE0) == 0xAA0003E0


def decode(w, pc):
    """Return (mnemonic, detail dict) or None."""
    if is_adrp(w):
        rd = w & 31
        return ('adrp', {'rd': rd, 'imm': adrp_val(pc, w)})
    if is_add_imm(w):
        sf = w >> 31
        imm12 = (w >> 10) & 0xfff
        sh = (w >> 22) & 1
        rn = (w >> 5) & 31
        rd = w & 31
        return ('add', {'rd': rd, 'rn': rn, 'imm': imm12 << (12 if sh else 0), 'sf': sf})
    if is_movz(w):
        sf = w >> 31; hw = (w >> 21) & 3; imm = (w >> 5) & 0xffff; rd = w & 31
        return ('movz', {'rd': rd, 'imm': imm << (16 * hw), 'sf': sf})
    if is_movk(w):
        sf = w >> 31; hw = (w >> 21) & 3; imm = (w >> 5) & 0xffff; rd = w & 31
        return ('movk', {'rd': rd, 'imm': imm, 'shift': 16 * hw, 'sf': sf})
    if is_bl(w):
        return ('bl', {'target': bl_target(pc, w)})
    if is_b(w):
        return ('b', {'target': b_target(pc, w)})
    if is_ldr_uoff(w):
        rt = w & 31; rn = (w >> 5) & 31; imm = ((w >> 10) & 0xfff) * 8
        size = 8 if (w & 0xFFC00000) == 0xF9400000 else 4
        return ('ldr', {'rt': rt, 'rn': rn, 'imm': imm, 'size': size})
    if is_str_uoff(w):
        rt = w & 31; rn = (w >> 5) & 31; imm = ((w >> 10) & 0xfff) * 8
        size = 8 if (w & 0xFFC00000) == 0xF9000000 else 4
        return ('str', {'rt': rt, 'rn': rn, 'imm': imm, 'size': size})
    if is_mov_reg(w):
        rd = w & 31; rm = (w >> 16) & 31
        return ('mov', {'rd': rd, 'rm': rm})
    return None


class Tracer:
    """Linear register tracker: maps xN -> int constant when provable."""

    def __init__(self, read64):
        self.read64 = read64

    def run(self, words_pcs):
        regs = {}
        out = []
        for pc, w in words_pcs:
            d = decode(w, pc)
            if d is None:
                # conservative: unknown writes invalidate nothing tracked precisely;
                # we just don't touch state.
                out.append((pc, w, None, dict(regs)))
                continue
            mn, p = d
            if mn == 'adrp':
                regs[p['rd']] = p['imm']
            elif mn == 'add':
                rn = regs.get(p['rn'])
                if rn is not None:
                    regs[p['rd']] = (rn + p['imm']) & ((1 << (64 if p['sf'] else 32)) - 1)
                else:
                    regs.pop(p['rd'], None)
            elif mn == 'movz':
                regs[p['rd']] = p['imm']
            elif mn == 'movk':
                old = regs.get(p['rd'], 0)
                mask = ~(0xffff << p['shift'])
                regs[p['rd']] = (old & mask) | (p['imm'] << p['shift'])
            elif mn == 'mov':
                if p['rm'] in regs:
                    regs[p['rd']] = regs[p['rm']]
                else:
                    regs.pop(p['rd'], None)
            elif mn == 'ldr':
                rn = regs.get(p['rn'])
                if rn is not None:
                    try:
                        regs[p['rt']] = self.read64(rn + p['imm'], p['size'])
                    except Exception:
                        regs.pop(p['rt'], None)
                else:
                    regs.pop(p['rt'], None)
            elif mn == 'str':
                pass
            out.append((pc, w, d, dict(regs)))
        return out
