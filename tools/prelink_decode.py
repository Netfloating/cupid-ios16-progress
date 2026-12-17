#!/usr/bin/env python3
"""
prelink_decode.py -- iOS 16 classic-prelink kext/vtable decoder (v1)

Decodes the prelinked MH_EXECUTE kernelcache used by the cupid/iOS-16.5 chain:

  * __PRELINK_INFO            -> XML kext inventory (239 kexts)
  * _PrelinkLinkKASLROffsets  -> every pointer relocation site (387543 on 20F66)
  * per-kext Mach-O headers   -> that kext's __TEXT / __TEXT_EXEC / __DATA* extents
  * contiguous relocations    -> C++ vtables (OSObject / IOKit classes)
  * className xrefs           -> best-effort class -> vtable association

Why earlier attempts found nothing:
  _find_vtable*.py scanned *raw, unrebased* bytes and treated only the kext's
  __TEXT (0x8378) as code. Real code lives in __TEXT_EXEC (0x34544), and all
  pointers are stored as absolute VAs that must be read at relocation sites.

Usage:
  python3 prelink_decode.py list [--filter STR]
  python3 prelink_decode.py vtables <bundle-id> [--min N] [--describe]
  python3 prelink_decode.py class <ClassName> [--describe]
  python3 prelink_decode.py reloc --va 0xADDR
  python3 prelink_decode.py bind <ClassName> [--list-methods]
  python3 prelink_decode.py meta <bundle-id> [--sigs] [--json] [--all]
  python3 prelink_decode.py metascan [--json] [bundle-id ...]

`meta` is the strict class->vtable binder.  It follows the OSMetaClass
machinery statically (IOKit kext ABI, validated on all 221 real kexts):

  __mod_init_func -> MetaClass ctor wrapper -> OSMetaClass ctor (via __stubs)
      args: x0=&gMetaClass, x1=#className, x2=&super::gMetaClass, x3=sizeof
  and the wrapper stores &MetaClass_vtable into [x0] right after the call.

Per-class data facts (validated on all kexts of 20F66):

  * gMetaClass is a 0x28-byte OSMetaClass object inside the kext's writable
    __DATA (__common/__bss); real ctors materialise &gMetaClass via adrp+add.
  * MetaClass vtable lives in __DATA_CONST,__const as 14 slots:
      slot0/1  destructors, slots2..12 inherited OSMetaClass virtuals,
      slot13   alloc():  concrete = `mov w1,#sizeof; bl operator new`
                         abstract = `mov x0,#0; ret`
    In LTO-built kexts all MetaClass vtables are packed together at the start
    of __const; they are not adjacent to the instance vtables.
  * desc block (optional; ld dead-strips it in many kexts):
      desc+0x00 &gMetaClass(this) / +0x08 &gMetaClass(super)
      +0x10 0 / +0x18 0 / +0x20 instance vtable
    When present it is just the linker-retained metaClass/superClass statics.

Instance vtable encoding rules:
  * slot2..6  = fixed kernel OSMetaClassBase virtuals
  * slot7     = getMetaClass(), a tiny kext function `adrp x0,&gMetaClass;
                add x0,x0,#off; ret` (adrp+add+ret, no call)
  * base      = (reloc site holding that getMetaClass fn) - 7*8
  * length    = forward run of reloc sites whose targets are code segments
                (stops at first zero/non-code qword)
  * abstract classes may have the instance vtable dead-stripped entirely
    (alloc()==NULL; 18 cases in 20F66); their MetaClass vtable still exists.
  * out-of-line duplicate MetaClass ctor copies may remain in __text; they take
    `this` in x0 from a caller and never materialise &gMetaClass, so they are
    rejected by requiring x0 to lie in the kext's writable __DATA.
  * one registration function may construct many classes; MetaClass vtable is
    recovered per call from the `adrp/add/str xR,[x0]` sequence right after it.
"""
from __future__ import annotations
import argparse
import re
import struct
import sys
from pathlib import Path

_ROOT = Path('/mnt/c/Users/Admin/WorkBuddy/2026-12-04-13-54-03')
sys.path.insert(0, str(_ROOT / 'UniXNU' / 'kits' / 'XnuPrelink'))
sys.path.insert(0, str(_ROOT))
import native_prelink as np          # noqa: E402
import kc_image                       # noqa: E402
import arm64mini as A                 # noqa: E402

DEFAULT_KC = str(_ROOT / 'UniXNU/out/ipsw/20F66/kernelcache.decompressed')
CODE_SEGS = ('__TEXT', '__TEXT_EXEC', '__PRELINK_TEXT', '__PLK_TEXT_EXEC')
DATA_SEGS = ('__DATA', '__DATA_CONST', '__PRELINK_DATA', '__PLK_DATA_CONST',
             '__LASTDATA_CONST', '__KLDDATA', '__BOOTDATA', '__KLD')


def printable(s: bytes) -> bool:
    return len(s) >= 3 and sum(32 <= b < 127 for b in s) >= 0.8 * len(s)


class PrelinkImage:
    def __init__(self, path: str):
        self.data = Path(path).read_bytes()
        self.img = np.macho(self.data)
        self.segs = self.img['segments']
        self.kc = kc_image.Image(self.data)
        self._load_info()
        self._load_relocs()

    # ---------- address translation ----------
    def va2off(self, va: int, length: int = 1) -> int:
        for s in self.segs:
            if s['va'] <= va and va + length <= s['va'] + s['filesize']:
                return s['fileoff'] + va - s['va']
        raise ValueError(f'unbacked VA {va:#x}')

    def off2va(self, off: int) -> int | None:
        for s in self.segs:
            if s['fileoff'] <= off < s['fileoff'] + s['filesize']:
                return s['va'] + off - s['fileoff']
        return None

    def read(self, va: int, n: int) -> bytes:
        o = self.va2off(va, n)
        return self.data[o:o + n]

    def cstring(self, va: int, limit: int = 256) -> str | None:
        try:
            o = self.va2off(va, 1)
        except ValueError:
            return None
        end = self.data.find(b'\0', o, o + limit)
        if end < 0:
            return None
        raw = self.data[o:end]
        return raw.decode('latin-1') if printable(raw) else None

    # ---------- prelink metadata ----------
    def _load_info(self):
        info = next(s for s in self.segs if s['name'] == '__PRELINK_INFO')
        o = self.va2off(info['va'], info['filesize'])
        self.meta = np.unserialize_xml(self.data[o:o + info['filesize']])
        self.entries = {e.get('CFBundleIdentifier', ''): e
                        for e in self.meta['_PrelinkInfoDictionary']}

    def _load_relocs(self):
        packed = self.meta['_PrelinkLinkKASLROffsets']
        count, = struct.unpack_from('<I', packed, 0)
        offs = struct.unpack_from(f'<{count}I', packed, 4)
        base = next(s['va'] for s in self.segs if s['name'] == '__PRELINK_TEXT')
        segs = self.segs
        data = self.data
        dlen = len(data)
        self.relocs: dict[int, int] = {}
        for off in offs:
            site = base + off
            fo = None
            for s in segs:
                if s['va'] <= site and site + 8 <= s['va'] + s['filesize']:
                    fo = s['fileoff'] + site - s['va']
                    break
            if fo is None or fo + 8 > dlen:
                continue
            self.relocs[site], = struct.unpack_from('<Q', data, fo)

    # ---------- kext helpers ----------
    def kext_segments(self, bid: str) -> list[dict]:
        e = self.entries.get(bid)
        if not e or '_PrelinkExecutableLoadAddr' not in e:
            return []
        try:
            fo = self.va2off(e['_PrelinkExecutableLoadAddr'], 32)
            return np.macho(self.data, fo)['segments']
        except (ValueError, struct.error):
            return []  # some codeless/odd kexts have non-standard headers

    def find_vtables(self, bid: str, min_slots: int = 4) -> list[dict]:
        segs = self.kext_segments(bid)
        if not segs:
            return []
        code = [(s['va'], s['va'] + s['filesize']) for s in segs
                if s['name'] in CODE_SEGS and s['filesize']]
        data = [(s['va'], s['va'] + s['filesize']) for s in segs
                if s['name'] in DATA_SEGS and s['filesize']]
        if not code or not data:
            return []

        def in_ranges(v):
            return any(a <= v < b for a, b in code)

        sites = sorted(site for site in self.relocs
                       if any(a <= site < b for a, b in data))
        runs, cur = [], []
        for site in sites:
            if in_ranges(self.relocs[site]):
                if cur and site == cur[-1] + 8:
                    cur.append(site)
                else:
                    if len(cur) >= min_slots:
                        runs.append(cur)
                    cur = [site]
            else:
                if len(cur) >= min_slots:
                    runs.append(cur)
                cur = []
        if len(cur) >= min_slots:
            runs.append(cur)
        return [{'va': r[0], 'end': r[-1] + 8, 'slots': len(r),
                 'targets': [self.relocs[s] for s in r], 'sites': r}
                for r in sorted(runs, key=len, reverse=True)]

    def describe(self, target: int, span: int = 0x180) -> list[str]:
        """Strings referenced by a function (cheap semantic hint)."""
        try:
            code = self.read(target, span)
        except ValueError:
            return []
        _, refs, _ = kc_image.scan(code, target)
        out = []
        for _, va, _kind in refs:
            s = self.cstring(va)
            if s and s not in out:
                out.append(s)
        return out

    def find_class(self, classname: str) -> dict:
        """Locate a class string + best-effort association to vtables."""
        needle = classname.encode() + b'\0'
        off = self.data.find(needle)
        result: dict = {'class': classname, 'string_off': off, 'string_va': None,
                        'ptr_xrefs': [], 'code_xrefs': []}
        if off < 0:
            return result
        va = self.off2va(off)
        result['string_va'] = va
        if va is None:
            return result
        # data pointers to the string (may be PAC-signed: match low 32 bits too)
        pat = struct.pack('<Q', va)
        pos = 0
        while True:
            i = self.data.find(pat, pos)
            if i < 0:
                break
            result['ptr_xrefs'].append({'file': i, 'va': self.off2va(i)})
            pos = i + 1
        # code adrp+add references
        for s in self.segs:
            if s['name'] not in CODE_SEGS or not s['filesize']:
                continue
            code = self.data[s['fileoff']:s['fileoff'] + s['filesize']]
            _, refs, _ = kc_image.scan(code, s['va'])
            for here, tgt, kind in refs:
                if tgt == va:
                    result['code_xrefs'].append({'site': here, 'kind': kind})
        return result


def cmd_list(args):
    p = PrelinkImage(args.kernel)
    print(f'{len(p.entries)} kexts in _PrelinkInfoDictionary')
    for bid, e in p.entries.items():
        if args.filter and args.filter.lower() not in bid.lower():
            continue
        load = e.get('_PrelinkExecutableLoadAddr')
        size = e.get('_PrelinkExecutableSize', 0)
        print(f'  {bid:60s} load={load:#x} size={size:#x}' if load
              else f'  {bid:60s} (codeless)')


def cmd_vtables(args):
    p = PrelinkImage(args.kernel)
    vts = p.find_vtables(args.bundle_id, args.min)
    print(f'{len(vts)} vtable-like runs in {args.bundle_id}')
    for vt in vts:
        print(f'\nvtable va={vt["va"]:#x}..{vt["end"]:#x} slots={vt["slots"]}')
        for i, t in enumerate(vt['targets'][:args.slots]):
            line = f'  [{i:2d}] {t:#x}'
            if args.describe:
                ss = p.describe(t)
                if ss:
                    line += '  ; ' + ' | '.join(ss[:3])
            print(line)


def cmd_class(args):
    p = PrelinkImage(args.kernel)
    r = p.find_class(args.class_name)
    print(f'class {args.class_name}:')
    print(f'  string file={r["string_off"]} va='
          f'{r["string_va"]:#x}' if r['string_va'] else '  not found')
    print(f'  pointer xrefs = {len(r["ptr_xrefs"])}')
    for x in r['ptr_xrefs'][:10]:
        print(f'    file={x["file"]:#x} va='
              f'{x["va"]:#x}' if x['va'] else f'    file={x["file"]:#x}')
    print(f'  code xrefs = {len(r["code_xrefs"])}')
    for x in r['code_xrefs'][:10]:
        print(f'    site {x["site"]:#x} ({x["kind"]})')
    if args.describe:
        for x in r['code_xrefs'][:6]:
            ss = p.describe(x['site'])
            if ss:
                print(f'    {x["site"]:#x}: ' + ' | '.join(ss[:4]))


def cmd_reloc(args):
    p = PrelinkImage(args.kernel)
    t = p.relocs.get(args.va)
    print(f'{args.va:#x} -> {t:#x}' if t else f'{args.va:#x} not a relocation site')


def cmd_methods(args):
    """Extract method signatures baked into __PRETTY_FUNCTION__ / assert strings."""
    p = PrelinkImage(args.kernel)
    # signatures look like "virtual int Foo::bar(...)" or "Foo::bar(const char*)"
    sig_re = re.compile(rb'((?:virtual\s+)?[A-Za-z_][\w:<>,\s\*&]*?\b(\w+)::(~?\w+)\s*\([^\n]{0,120})')
    found: dict[str, list[int]] = {}
    for s in p.segs:
        if s['name'] not in ('__PRELINK_TEXT', '__PLK_TEXT_EXEC') or not s['filesize']:
            continue
        blob = p.data[s['fileoff']:s['fileoff'] + s['filesize']]
        for m in sig_re.finditer(blob):
            sig = m.group(1).decode('latin-1').strip().rstrip('\0')
            if args.filter and args.filter.lower() not in sig.lower():
                continue
            va = s['va'] + m.start()
            found.setdefault(sig, []).append(va)
    print(f'{len(found)} distinct method signatures'
          + (f' matching "{args.filter}"' if args.filter else ''))
    for sig, vas in sorted(found.items()):
        print(f'  {sig}')
        if args.verbose:
            print(f'      @ {", ".join(hex(v) for v in vas[:4])}')


SIG_RE = re.compile(
    rb'((?:virtual\s+)?[A-Za-z_][\w:<>,\s\*&]*?\b(\w+)::(~?\w+)\s*\([^\n]{0,120})')


def bind_class(p, class_name, min_run=4, span=0x400):
    """Bind a class name to vtable(s) by counting DISTINCT method signatures.

    A slot's target function is disassembled; any __PRETTY_FUNCTION__ / assert
    string it references that mentions `Class::` is a signature hit. Shared
    helpers (e.g. surface_complete) appear across many vtables, so we score on
    the count of DISTINCT signature strings and mark confidence:
      high   >=4 distinct methods
      medium 2-3
      low    1
    """
    marker = class_name + '::'
    # collect all signature strings for this class across both TEXT code segments
    class_sigs = set()
    for s in p.segs:
        if s['name'] not in ('__PRELINK_TEXT', '__PLK_TEXT_EXEC') or not s['filesize']:
            continue
        blob = p.data[s['fileoff']:s['fileoff'] + s['filesize']]
        for m in SIG_RE.finditer(blob):
            sig = m.group(1).decode('latin-1').strip().rstrip('\0')
            if marker in sig:
                class_sigs.add(sig)
    # vtables of every kext that has code
    results = []
    for bid, e in p.entries.items():
        if '_PrelinkExecutableLoadAddr' not in e:
            continue
        vts = p.find_vtables(bid, min_run)
        for vt in vts:
            hits = {}   # slot index -> set of distinct matching signatures
            targets = vt['targets']
            ordered = sorted(set(targets))
            for i, target in enumerate(targets):
                # Bound the scan at the next higher vtable target: that is the
                # approximate end of this function. A fixed span reads into
                # neighbouring functions and yields false multi-slot hits.
                nxt = next((t for t in ordered if t > target), None)
                fspan = max(8, min(span, (nxt - target) if nxt else span))
                ss = p.describe(target, fspan)
                matched = {x for x in ss if marker in x}
                if matched:
                    hits[i] = matched
            distinct = set().union(*hits.values()) if hits else set()
            if not distinct:
                continue
            conf = 'high' if len(distinct) >= 4 else ('medium' if len(distinct) >= 2 else 'low')
            results.append({'bid': bid, 'va': vt['va'], 'slots': vt['slots'],
                            'distinct': len(distinct), 'hits': hits, 'confidence': conf,
                            'signatures': distinct})
    results.sort(key=lambda r: (r['distinct'], r['slots']), reverse=True)
    return class_sigs, results


def cmd_bind(args):
    p = PrelinkImage(args.kernel)
    class_sigs, results = bind_class(p, args.class_name, args.min, args.span)
    print(f'class {args.class_name}: {len(class_sigs)} distinct method signatures in image')
    print(f'{len(results)} vtable(s) reference >=1 of them\n')
    for r in results:
        print(f'[{r["confidence"]:6s}] {r["bid"]}  vtable@{r["va"]:#x} '
              f'slots={r["slots"]} distinct_methods={r["distinct"]}')
        for i in sorted(r['hits']):
            for sig in sorted(r['hits'][i]):
                print(f'         [{i:2d}] {sig[:100]}')
        print()
    if args.list_methods:
        print('=== all class signatures ===')
        for sig in sorted(class_sigs):
            print(f'  {sig}')


class MetaBinder:
    """Strict OSMetaClass-driven class -> vtable binder (see module docstring)."""

    def __init__(self, p: PrelinkImage):
        self.p = p
        self.syms = np.exports(p.data, p.img)
        self.ctor_addrs = {a for a, ns in self.syms.items()
                           for n in ns if n.startswith('__ZN11OSMetaClassC')}
        self.tracer = A.Tracer(self._read64)

    # ---- primitives ----
    def seg_of(self, v):
        for s in self.p.segs:
            if s['va'] <= v < s['va'] + s['size']:
                return s['name']
        return None

    def _read64(self, va, size=8):
        if size == 4:
            return struct.unpack('<I', self.p.read(va, 4))[0]
        return struct.unpack('<Q', self.p.read(va, 8))[0]

    def raw64(self, va):
        try:
            return struct.unpack('<Q', self.p.read(va, 8))[0]
        except ValueError:
            return None

    def in_ranges(self, v, rs):
        return any(a <= v < b for a, b in rs)

    # ---- kext reconstruction ----
    def kext_layout(self, bid):
        p = self.p
        e = p.entries.get(bid)
        if not e or '_PrelinkExecutableLoadAddr' not in e:
            raise SystemExit(f'no such kext (or codeless): {bid}')
        try:
            fo = p.va2off(e['_PrelinkExecutableLoadAddr'], 32)
            mod = np.macho(p.data, fo)
        except (ValueError, struct.error):
            raise SystemExit(f'malformed kext header: {bid}')
        code = [(s['va'], s['va'] + s['filesize']) for s in mod['segments']
                if s['name'] in CODE_SEGS and s['filesize']]
        data = [(s['va'], s['va'] + s['filesize']) for s in mod['segments']
                if s['name'] in DATA_SEGS and s['filesize']]
        stubs = [(sec['va'], sec['size'])
                 for s in mod['segments'] for sec in s.get('sections', [])
                 if sec['name'] == '__stubs' and sec['size']]
        return mod, code, data, stubs

    def stub_map(self, stub_sections):
        d, p = self.p.data, self.p
        out = {}
        for va0, size in stub_sections:
            pc = va0
            while pc < va0 + size:
                try:
                    w0, w1, w2 = struct.unpack_from('<III', d, p.va2off(pc, 12))
                except Exception:
                    break
                if (w0 & 0x9F00001F) == 0x90000010 and (w1 & 0xFFC003FF) == 0xF9400210 \
                        and w2 == 0xD61F0200:
                    page = A.adrp_val(pc, w0)
                    got = page + (((w1 >> 10) & 0xfff) << 3)
                    try:
                        tgt = struct.unpack_from('<Q', d, p.va2off(got, 8))[0]
                    except Exception:
                        pc += 12
                        continue
                    out[pc] = (got, tgt)
                    pc += 12
                else:
                    pc += 4
        return out

    def text_bl(self, code):
        d, p = self.p.data, self.p
        out = []
        for lo, hi in code:
            fo = p.va2off(lo, hi - lo)
            blob = d[fo:fo + (hi - lo)]
            for i in range(0, len(blob) - 3, 4):
                w, = struct.unpack_from('<I', blob, i)
                if (w & 0xFC000000) == 0x94000000:  # BL
                    tgt = (lo + i + A.sext(w & 0x3ffffff, 26) * 4) & 0xffffffffffffffff
                    out.append((lo + i, tgt))
        return out

    def func_start(self, pc, lo, hi):
        # Terminators: RET/RETAA/RETAB, BR, unconditional B.  The B/BR cases
        # matter because kexts place tiny branch thunks right before a real
        # function; ignoring them made func_start run back into the thunks.
        a = pc - 4
        while a >= lo:
            w, = struct.unpack_from('<I', self.p.data, self.p.va2off(a, 4))
            if (w in (0xD65F03C0, 0xD65F0BFF, 0xD65F0FFF)
                    or (w & 0xFFFFFC1F) == 0xD61F0000
                    or (w & 0xFC000000) == 0x14000000):
                return a + 4
            a -= 4
        return lo

    def emulate(self, start, end):
        fo = self.p.va2off(start, end - start)
        blob = self.p.data[fo:fo + (end - start)]
        words = struct.unpack_from('<%dI' % ((end - start) // 4), blob)
        return self.tracer.run([(start + i * 4, w) for i, w in enumerate(words)])

    @staticmethod
    def _is_terminator(w):
        return (w == 0xD65F03C0 or (w & 0xFC000000) == 0x14000000
                or (w & 0xFFFFF01F) == 0xD4200020)

    def returns_const(self, fn, const, lo, hi):
        """fn computes x0=const via adrp+add and returns before any b/bl/brk."""
        if not (lo <= fn < hi):
            return False
        n = min(0x40, hi - fn)
        blob = self.p.read(fn, n)
        w = list(struct.unpack_from('<%dI' % (n // 4), blob))
        matched = False
        i = 0
        while i < len(w):
            wi = w[i]
            if wi == 0xD65F03C0:
                return matched
            if (wi & 0xFC000000) in (0x14000000, 0x94000000) or (wi & 0xFFFFF01F) == 0xD4200020:
                return False
            if A.is_adrp(wi):
                rd = wi & 31
                val = A.adrp_val(fn + i * 4, wi)
                j = i + 1
                while j < len(w) and j <= i + 3:
                    wj = w[j]
                    if A.is_add_imm(wj) and (wj & 31) == rd and ((wj >> 5) & 31) == rd:
                        val = (val + A.decode(wj, fn + j * 4)[1]['imm']) & 0xffffffffffffffff
                        j += 1
                    else:
                        break
                if rd == 0 and val == const:
                    matched = True
                i = j
                continue
            i += 1
        return matched

    def alloc_kind(self, fn, size, lo, hi):
        """Classify MetaClass::alloc() body: 'concrete' (new size) or 'abstract' (NULL)."""
        if not (lo <= fn < hi):
            return None, None
        n = min(0x60, hi - fn)
        blob = self.p.read(fn, n)
        w = list(struct.unpack_from('<%dI' % (n // 4), blob))
        vals = set()      # size args arriving in w0/x0 (new(tag,size)) or w1
        vals0 = set()     # constants arriving in w0/x0
        cur = {}          # rd -> running constant built from movz + movk (rd 0/1)

        def snap():
            if 0 in cur:
                vals0.add(cur[0])
                vals.add(cur[0])
            if 1 in cur:
                vals.add(cur[1])

        for k, wk in enumerate(w):
            if wk == 0xD65F03C0:
                snap()
                break
            if A.is_movz(wk):
                rd = wk & 31
                if rd in (0, 1):
                    cur[rd] = A.decode(wk, fn + k * 4)[1]['imm']
                continue
            if A.is_movk(wk):
                rd = wk & 31
                if rd in (0, 1):
                    d = A.decode(wk, fn + k * 4)[1]
                    cur[rd] = ((cur.get(rd, 0) & ~(0xffff << d['shift']))
                               | (d['imm'] << d['shift'])) & 0xffffffffffffffff
                continue
            if A.is_bl(wk):
                snap()
                cur.clear()
                continue
        if size in vals:
            return 'concrete', size
        if 0 in vals0:
            return 'abstract', 0
        return None, None

    def const_ret(self, fn, lo, hi):
        """Tiny getter: fn computes x0=const (adrp+add) and returns; else None."""
        if not (lo <= fn < hi):
            return None
        n = min(0x40, hi - fn)
        blob = self.p.read(fn, n)
        w = list(struct.unpack_from('<%dI' % (n // 4), blob))
        val = None
        i = 0
        while i < len(w):
            wi = w[i]
            if wi == 0xD65F03C0:
                return val
            if (wi & 0xFC000000) in (0x14000000, 0x94000000) or (wi & 0xFFFFF01F) == 0xD4200020:
                return None
            if A.is_adrp(wi):
                rd = wi & 31
                v = A.adrp_val(fn + i * 4, wi)
                j = i + 1
                while j < len(w) and j <= i + 3:
                    wj = w[j]
                    if A.is_add_imm(wj) and (wj & 31) == rd and ((wj >> 5) & 31) == rd:
                        v = (v + A.decode(wj, fn + j * 4)[1]['imm']) & 0xffffffffffffffff
                        j += 1
                    else:
                        break
                if rd == 0:
                    val = v
                i = j
                continue
            i += 1
        return None

    def in_code_any(self, v):
        s = self.seg_of(v)
        return s in CODE_SEGS

    def in_writable(self, v):
        """gMetaClass is a mutable global: __DATA (__common/__bss/__data)."""
        return self.seg_of(v) in ('__DATA', '__PRELINK_DATA')

    def meta_vt_after(self, cpc, data):
        """Recover &X::MetaClass vtable from the code right after the
        OSMetaClass ctor call:  adrp xR,page; add xR,xR,#imm; str xR,[x0].
        This works even when one init function constructs many classes."""
        p = self.p
        try:
            n = 12
            blob = p.read(cpc + 4, n * 4)
            ws = list(struct.unpack_from('<%dI' % n, blob))
        except (ValueError, struct.error):
            return None
        i = 0
        while i < len(ws):
            w = ws[i]
            if A.is_adrp(w):
                rd = w & 31
                val = A.adrp_val(cpc + 4 + i * 4, w)
                j = i + 1
                while j < len(ws) and j <= i + 3:
                    wj = ws[j]
                    if A.is_add_imm(wj) and (wj & 31) == rd and ((wj >> 5) & 31) == rd:
                        val = (val + A.decode(wj, cpc + 4 + j * 4)[1]['imm']) & 0xffffffffffffffff
                        j += 1
                    else:
                        break
                if self.in_ranges(val, data):
                    for k in range(j, min(j + 3, len(ws))):
                        d = A.decode(ws[k], cpc + 4 + k * 4)
                        if d and d[0] == 'str' and d[1].get('rt') == rd:
                            return val
                i = j
                continue
            i += 1
        return None

    def find_vtable_by_gm(self, gm, code_r, data):
        """Strict locator: slot7 of an instance vtable is getMetaClass().

        Find every tiny function in the kext that returns `gm` (adrp+add;ret);
        its address must appear as a relocated vtable slot.  Because slot7 is
        always getMetaClass, the vtable base is exactly site - 7*8.  Then walk
        forward over the contiguous run of code relocations to get the length.
        """
        p = self.p
        if gm is None:
            return None
        cache = {}
        for s, t in p.relocs.items():
            if not self.in_ranges(s, data) or not self.in_ranges(t, code_r):
                continue
            if t not in cache:
                lo, hi = next(((a, b) for a, b in code_r if a <= t < b), (0, 0))
                cache[t] = self.const_ret(t, lo, hi) if lo else None
            if cache[t] != gm:
                continue
            base = s - 0x38
            if base % 8 or base < 0:
                continue
            if not all(p.relocs.get(base + i * 8) is not None
                       and self.in_code_any(p.relocs[base + i * 8]) for i in range(8)):
                continue
            # walk forward to the end of the table (first zero / non-code)
            a = s + 8
            n = 8
            while n < 4000:
                tt = p.relocs.get(a)
                if tt is None or not self.in_code_any(tt):
                    break
                a += 8
                n += 1
            targets = [p.relocs[base + i * 8] for i in range(n)]
            own = [(i, tt) for i, tt in enumerate(targets) if self.in_ranges(tt, code_r)]
            return dict(base=base, end=base + n * 8, slots=n, targets=targets,
                        own=own, slot7=targets[7], slot7_fn=t)
        return None

    # ---- main ----
    def bind_kext(self, bid):
        p = self.p
        mod, code, data, stub_secs = self.kext_layout(bid)
        lo_all = min(a for a, b in code)
        stubs = self.stub_map(stub_secs)
        ctor_stubs = {spc for spc, (got, tgt) in stubs.items() if tgt in self.ctor_addrs}
        bls = self.text_bl(code)
        ctor_calls = [(pc, t) for pc, t in bls if t in ctor_stubs]

        def callers_of(target):
            return [pc for pc, t in bls if t == target]

        def range_of(v):
            for a, b in code:
                if a <= v < b:
                    return a, b
            return lo_all, lo_all

        def resolve_gm(func_addr, depth=0):
            if depth > 6:
                return None
            res = []
            for cpc in callers_of(func_addr):
                st = self.func_start(cpc, *range_of(cpc))
                try:
                    tr = self.emulate(st, cpc + 4)
                except ValueError:
                    continue
                x0 = tr[-1][3].get(0) if tr else None
                if x0 is not None and self.in_ranges(x0, data):
                    res.append(x0)
                else:
                    sub = resolve_gm(st, depth + 1)
                    if sub:
                        res.extend(sub)
            return res

        def consts_in_func(st):
            seg_hi = next(b for a, b in code if a <= st < b)
            tfull = self.emulate(st, min(st + 0x120, seg_hi))
            cut = len(tfull)
            for k, item in enumerate(tfull):
                wk = item[1]
                if self._is_terminator(wk):
                    cut = k + 1
                    break
            tfull = tfull[:cut]
            out = []
            i = 0
            while i < len(tfull):
                w = tfull[i][1]
                if A.is_adrp(w):
                    rd = w & 31
                    val = A.adrp_val(tfull[i][0], w)
                    j = i + 1
                    while j < len(tfull) and j <= i + 3:
                        wj = tfull[j][1]
                        if A.is_add_imm(wj) and (wj & 31) == rd and ((wj >> 5) & 31) == rd:
                            val = (val + A.decode(wj, tfull[j][0])[1]['imm']) & 0xffffffffffffffff
                            out.append((j, rd, val))
                            j += 1
                        else:
                            break
                    i = j
                    continue
                i += 1
            return out

        def desc_ok(site, gm, super_gm):
            if p.relocs.get(site) != gm:
                return False
            if super_gm is not None and p.relocs.get(site + 8) != super_gm:
                return False
            if not self.in_ranges(site, data):
                return False
            if self.raw64(site + 0x10) != 0 or self.raw64(site + 0x18) != 0:
                return False
            return p.relocs.get(site + 0x20) is not None

        def find_desc_by_gm(gm, super_gm):
            if gm is None:
                return None
            hits = [s for s, t in p.relocs.items() if t == gm and desc_ok(s, gm, super_gm)]
            return hits[0] if hits else None

        def vt_end(base):
            a = base
            n = 0
            while self.raw64(a) != 0 and p.relocs.get(a) is not None:
                n += 1
                a += 8
                if n > 4000:
                    break
            return a

        def find_desc_by_meta_vt(super_gm, meta_vt):
            """Fallback when gMetaClass could not be resolved from callers.

            Here `site` is the descriptor's super-gMetaClass field (= desc+8):
              site-8: &gMetaClass(this)  site: &gMetaClass(super)
              site+8: 0                  site+0x10: 0
              site+0x18: vtable[0] ...    vtable ends right before meta_vt
            """
            if meta_vt is None or super_gm is None:
                return None
            for site in p.relocs:
                if p.relocs.get(site) != super_gm or not self.in_ranges(site, data):
                    continue
                if self.raw64(site - 8) is None:
                    continue
                if self.raw64(site + 8) != 0 or self.raw64(site + 0x10) != 0:
                    continue
                if self.raw64(site + 0x18) in (0, None):
                    continue
                end = vt_end(site + 0x18)
                if 0 <= meta_vt - end <= 0x60:
                    return site - 8
            return None

        classes = []
        for cpc, _stub in ctor_calls:
            # NB: one init function may construct many classes (multi-class
            # registration wrapper), so never skip by function start.
            st = self.func_start(cpc, *range_of(cpc))
            try:
                tr = self.emulate(st, cpc + 4)
                consts = consts_in_func(st)
            except ValueError:
                continue
            if not tr:
                continue
            regs = tr[-1][3]
            x0, x1, x2, x3 = regs.get(0), regs.get(1), regs.get(2), regs.get(3)
            if x1 is None or x3 is None:
                continue
            name = p.cstring(x1, 96)
            if not name:
                continue
            super_gm = x2
            # x0 at the call site is the implicit `this` = &ClassName::gMetaClass
            gm = None
            if x0 is not None and self.in_writable(x0) and x0 % 8 == 0:
                gm = x0
            if gm is None:
                gm_cands = resolve_gm(st)
                # prefer a candidate that matches a real descriptor
                for g in gm_cands:
                    if find_desc_by_gm(g, super_gm):
                        gm = g
                        break
                if gm is None and gm_cands:
                    gm = gm_cands[0]
            if gm is None or not self.in_writable(gm):
                # Dead out-of-line copies of MetaClass ctors (or thunks that
                # receive `this` in x0 from a caller) carry no resolvable
                # &gMetaClass; the real registration site always materialises
                # it via adrp+add into the kext's writable __DATA.  Skip them.
                continue
            meta_vt = self.meta_vt_after(cpc, data)
            if meta_vt is None:
                for _, rd, v in consts:
                    if self.in_ranges(v, data) and v not in (super_gm, gm):
                        meta_vt = v
            classes.append(dict(name=name, size=x3, super_gm=super_gm,
                                gmetaclass=gm, meta_vtable=meta_vt,
                                ctor=st, call=cpc, code=code))

        def build_vt(c, code_r, base, end, targets, own, desc):
            slot7 = targets[7] if len(targets) > 7 else None
            rng7 = next(((x, y) for x, y in code_r if x <= slot7 < y), (0, 0)) if slot7 else (0, 0)
            if c['gmetaclass'] is None and rng7[0]:
                g = self.const_ret(slot7, *rng7)
                if g is not None and self.in_ranges(g, data):
                    c['gmetaclass'] = g
            gm = c['gmetaclass']
            slot7_ok = bool(slot7 is not None and gm is not None and rng7[0]
                            and self.returns_const(slot7, gm, *rng7))
            mc = c['meta_vtable']
            alloc = None
            if mc is not None:
                # alloc() is always MetaClass vtable slot 13:
                #   abstract: mov x0,#0; ret
                #   concrete: mov w1,#sizeof; bl operator new
                t = p.relocs.get(mc + 13 * 8)
                rng = next(((x, y) for x, y in code_r if x <= t < y), (0, 0)) if t else (0, 0)
                if rng[0]:
                    kind, _ = self.alloc_kind(t, c['size'], *rng)
                    if kind:
                        alloc = dict(slot=13, fn=t, kind=kind)
            return dict(desc=desc, base=base, end=end, slots=len(targets),
                        targets=targets, own=own, slot7=slot7, slot7_ok=slot7_ok,
                        alloc=alloc,
                        adjacent=(mc is not None and 0 <= mc - end <= 0x60))

        out = []
        for c in classes:
            code_r = c.pop('code')
            desc = find_desc_by_gm(c['gmetaclass'], c['super_gm'])
            vt = None
            if desc is not None:
                base = desc + 0x20
                end = vt_end(base)
                targets = [p.relocs[a] for a in range(base, end, 8)]
                own = [(i, t) for i, t in enumerate(targets) if self.in_ranges(t, code_r)]
                vt = build_vt(c, code_r, base, end, targets, own, desc)
            if (vt is None or not vt['slot7_ok']) and c['gmetaclass'] is not None:
                # Compiler dead-stripped the static metaClass/superClass block
                # (common in big kexts) -> no descriptor; slot7=getMetaClass()
                # returning gMetaClass pins the vtable base exactly.
                fv = self.find_vtable_by_gm(c['gmetaclass'], code_r, data)
                if fv is not None:
                    alt = build_vt(c, code_r, fv['base'], fv['end'],
                                   fv['targets'], fv['own'], desc)
                    if vt is None or alt['slot7_ok'] or not vt['slot7_ok']:
                        vt = alt
            if vt is None and c['meta_vtable'] is not None:
                t = p.relocs.get(c['meta_vtable'] + 13 * 8)
                rng = next(((x, y) for x, y in code_r if x <= t < y), (0, 0)) if t else (0, 0)
                if rng[0]:
                    kind, _ = self.alloc_kind(t, c['size'], *rng)
                    if kind:
                        c['alloc_hint'] = kind
            out.append((c, vt))
        # collapse duplicate ctor wrappers (same class name+size); keep the
        # best-resolved record (verified vtable > vtable > gm > bare)
        best, order = {}, []
        for c, vt in out:
            key = (c['name'], c['size'])
            score = ((4 if vt['slot7_ok'] else 2) if vt else 0) \
                    + (2 if c['gmetaclass'] and self.in_writable(c['gmetaclass']) else 0) \
                    + (1 if c['meta_vtable'] is not None else 0)
            if key not in best:
                best[key] = (score, c, vt)
                order.append(key)
            elif score > best[key][0]:
                best[key] = (score, c, vt)
        out = [(best[k][1], best[k][2]) for k in order]
        meta = dict(bid=bid, n_stubs=len(stubs), n_ctor_stubs=len(ctor_stubs),
                    n_ctor_calls=len(ctor_calls), n_classes=len(out))
        return meta, out


def _sigs_for_slots(p: PrelinkImage, c: dict, vt: dict):
    """Attach best-effort ClassName::method signatures to own vtable slots."""
    if not vt:
        return {}
    marker = c['name'] + '::'
    targets = vt['targets']
    ordered = sorted(set(targets))
    res = {}
    for i, t in vt['own']:
        nxt = next((x for x in ordered if x > t), None)
        fspan = max(8, min(0x400, (nxt - t) if nxt else 0x400))
        try:
            ss = p.describe(t, fspan)
        except Exception:
            ss = []
        hits = []
        for s in ss:
            if marker in s:
                hits.append(s)
        if hits:
            res[i] = hits[0]
    return res


def cmd_meta(args):
    import json as _json
    p = PrelinkImage(args.kernel)
    mb = MetaBinder(p)
    meta, rows = mb.bind_kext(args.bundle_id)
    resolved = sum(1 for _, vt in rows if vt)
    if not args.all:
        rows = [(c, vt) for c, vt in rows if vt]
    if args.json:
        js = []
        for c, vt in rows:
            d = dict(name=c['name'], size=c['size'],
                     super_gm=None if c['super_gm'] is None else hex(c['super_gm']),
                     gmetaclass=None if c['gmetaclass'] is None else hex(c['gmetaclass']),
                     meta_vtable=None if c['meta_vtable'] is None else hex(c['meta_vtable']),
                     ctor=hex(c['ctor']))
            if c.get('alloc_hint'):
                d['alloc_hint'] = c['alloc_hint']
            if vt:
                d.update(vtable_base=hex(vt['base']), vtable_end=hex(vt['end']),
                         slots=vt['slots'], slot7=hex(vt['slot7']) if vt['slot7'] else None,
                         slot7_is_getMetaClass=vt['slot7_ok'],
                         desc=None if vt['desc'] is None else hex(vt['desc']),
                         own_slots=[[i, hex(t)] for i, t in vt['own']],
                         alloc=None if vt['alloc'] is None else
                         dict(slot=vt['alloc']['slot'], fn=hex(vt['alloc']['fn']), kind=vt['alloc']['kind']))
            js.append(d)
        print(_json.dumps(dict(meta=meta, classes=js), indent=1))
        return

    print(f"kext {meta['bid']}: {meta['n_stubs']} stubs, {meta['n_ctor_stubs']} OSMetaClass-ctor "
          f"stub(s), {meta['n_ctor_calls']} ctor call sites, {meta['n_classes']} class record(s), "
          f"{resolved} with vtable")
    for c, vt in rows:
        print()
        gm, sg = c['gmetaclass'], c['super_gm']
        print(f"{c['name']}  size={c['size']:#x}  super_gm={sg if sg is None else hex(sg)}")
        print(f"  gMetaClass={gm if gm is None else hex(gm)}  "
              f"MetaClassVtable={c['meta_vtable'] if c['meta_vtable'] is None else hex(c['meta_vtable'])}  "
              f"ctor={c['ctor']:#x}")
        if not vt:
            why = ''
            if c.get('alloc_hint') == 'abstract':
                why = ' (abstract: alloc()=NULL, instance vtable dead-stripped)'
            elif c.get('alloc_hint') == 'concrete':
                why = ' (concrete class but vtable unresolved)'
            print('  INSTANCE VTABLE: not found' + why)
            continue
        alloc_txt = ''
        if vt['alloc']:
            a = vt['alloc']
            alloc_txt = f"  alloc=slot{a['slot']}:{a['kind']}({a['fn']:#x})"
        desc_txt = 'none(statics stripped)' if vt['desc'] is None else f"{vt['desc']:#x}"
        print(f"  desc={desc_txt}  INSTANCE VTABLE {vt['base']:#x}..{vt['end']:#x}  "
              f"slots={vt['slots']}  own(kext)={len(vt['own'])}  "
              f"slot7={'getMetaClass' if vt['slot7_ok'] else 'UNVERIFIED'}{alloc_txt}")
        sigs = {}
        if args.sigs:
            sigs = _sigs_for_slots(p, c, vt)
        if sigs:
            for i, t in vt['own']:
                s = sigs.get(i)
                if s:
                    print(f"    [{i:3d}] {t:#x}  {s[:110]}")
                else:
                    print(f"    [{i:3d}] {t:#x}")
        else:
            print('  own slots: ' + ', '.join(f'[{i}]{t:#x}' for i, t in vt['own']))


def cmd_metascan(args):
    """Enumerate OSMetaClass records of every kext and summarise coverage."""
    import json as _json
    p = PrelinkImage(args.kernel)
    mb = MetaBinder(p)
    bids = sorted(b for b, e in p.entries.items() if '_PrelinkExecutableLoadAddr' in e)
    only = set(args.bundle_id or [])
    db, tot = {}, dict(kexts=0, skipped=0, classes=0, vt=0, verified=0,
                       abstract_no_vt=0, other_no_vt=0)
    for bid in bids:
        if only and bid not in only:
            continue
        try:
            meta, rows = mb.bind_kext(bid)
        except SystemExit as e:
            tot['skipped'] += 1
            if not args.json:
                print(f"{bid:58s} skip ({e})")
            continue
        nvt = sum(1 for c, vt in rows if vt)
        nok = sum(1 for c, vt in rows if vt and vt['slot7_ok'])
        nabs = sum(1 for c, vt in rows if not vt and c.get('alloc_hint') == 'abstract')
        nother = len(rows) - nvt - nabs
        tot['kexts'] += 1; tot['classes'] += len(rows); tot['vt'] += nvt
        tot['verified'] += nok; tot['abstract_no_vt'] += nabs; tot['other_no_vt'] += nother
        cls = []
        for c, vt in rows:
            d = dict(name=c['name'], size=c['size'],
                     super_gm=None if c['super_gm'] is None else hex(c['super_gm']),
                     gmetaclass=None if c['gmetaclass'] is None else hex(c['gmetaclass']),
                     meta_vtable=None if c['meta_vtable'] is None else hex(c['meta_vtable']),
                     ctor=hex(c['ctor']))
            if vt:
                d.update(vtable_base=hex(vt['base']), vtable_end=hex(vt['end']),
                         slots=vt['slots'], slot7=hex(vt['slot7']) if vt['slot7'] else None,
                         slot7_is_getMetaClass=vt['slot7_ok'],
                         desc=None if vt['desc'] is None else hex(vt['desc']),
                         alloc=None if vt['alloc'] is None else
                         dict(slot=vt['alloc']['slot'], fn=hex(vt['alloc']['fn']),
                              kind=vt['alloc']['kind']))
            elif c.get('alloc_hint'):
                d['alloc_hint'] = c['alloc_hint']
            cls.append(d)
        db[bid] = cls
        if not args.json:
            print(f"{bid:58s} classes={len(rows):3d} vt={nvt:3d} verified={nok:3d} "
                  f"abstract_novt={nabs:2d} other={nother}")
    if args.json:
        print(_json.dumps(dict(totals=tot, kexts=db), indent=1))
    else:
        print("\nTOTAL: kexts={kexts} skipped={skipped} classes={classes} "
              "vt={vt} slot7_verified={verified} abstract_no_vt={abstract_no_vt} "
              "other_no_vt={other_no_vt}".format(**tot))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--kernel', default=DEFAULT_KC)
    sub = ap.add_subparsers(dest='cmd', required=True)

    l = sub.add_parser('list'); l.set_defaults(fn=cmd_list)
    l.add_argument('--filter')

    v = sub.add_parser('vtables'); v.set_defaults(fn=cmd_vtables)
    v.add_argument('bundle_id')
    v.add_argument('--min', type=int, default=4)
    v.add_argument('--slots', type=int, default=16)
    v.add_argument('--describe', action='store_true')

    c = sub.add_parser('class'); c.set_defaults(fn=cmd_class)
    c.add_argument('class_name')
    c.add_argument('--describe', action='store_true')

    r = sub.add_parser('reloc'); r.set_defaults(fn=cmd_reloc)
    r.add_argument('--va', type=lambda s: int(s, 0), required=True)

    m = sub.add_parser('methods'); m.set_defaults(fn=cmd_methods)
    m.add_argument('--filter')
    m.add_argument('--verbose', action='store_true')

    b = sub.add_parser('bind'); b.set_defaults(fn=cmd_bind)
    b.add_argument('class_name')
    b.add_argument('--min', type=int, default=4)
    b.add_argument('--span', type=lambda s: int(s, 0), default=0x400)
    b.add_argument('--list-methods', action='store_true')

    mt = sub.add_parser('meta'); mt.set_defaults(fn=cmd_meta)
    mt.add_argument('bundle_id')
    mt.add_argument('--sigs', action='store_true', help='attach Class::method names to own slots')
    mt.add_argument('--json', action='store_true')
    mt.add_argument('--all', action='store_true', help='also show unresolved ctor records')

    ms = sub.add_parser('metascan'); ms.set_defaults(fn=cmd_metascan)
    ms.add_argument('bundle_id', nargs='*', help='optional subset of kext bundle ids')
    ms.add_argument('--json', action='store_true')

    args = ap.parse_args()
    args.fn(args)


if __name__ == '__main__':
    main()
