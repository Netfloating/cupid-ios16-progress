#!/usr/bin/env python3
"""Export the 2347 OSMetaClass records to a sorted Excel workbook.

Reads /opt/hackios-native/tools/OSMetaClass-db.json (metascan output) and
writes OSMetaClass-classes.xlsx in the workspace root:

    sheet "Classes"  - one row per class, sorted by classSize (desc)
    sheet "Summary"  - totals, per-kext and classSize-bucket statistics
"""
import json
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path('/mnt/c/Users/Admin/WorkBuddy/2026-12-04-13-54-03')
DB = Path('/opt/hackios-native/tools/OSMetaClass-db.json')
OUT = ROOT / 'OSMetaClass-classes.xlsx'

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'UniXNU' / 'kits' / 'XnuPrelink'))

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo

import prelink_decode as P  # noqa: E402

HDR_FILL = PatternFill('solid', fgColor='1F3864')
HDR_FONT = Font(color='FFFFFF', bold=True, size=11)
MONO = Font(name='Consolas', size=10)


def hexint(v):
    if v is None:
        return None
    if isinstance(v, int):
        return v
    try:
        return int(v, 16) if isinstance(v, str) else int(v)
    except (TypeError, ValueError):
        return None


def _demangle_gm(n):
    """__ZN9IOService10gMetaClassE -> IOService  (old ABI length-prefixed)."""
    body = n[4:-1] if n.endswith('E') else n[4:]
    parts, i = [], 0
    while i < len(body):
        j = i
        while j < len(body) and body[j].isdigit():
            j += 1
        if j == i:
            break
        ln = int(body[i:j])
        name = body[j:j + ln]
        if len(name) != ln:
            break
        parts.append(name)
        i = j + ln
    parts = [p for p in parts if p != 'gMetaClass']
    return '::'.join(parts) or None


def kernel_gm_names():
    """addr -> class name for kernel-exported <Class>::gMetaClass symbols."""
    p = P.PrelinkImage(P.DEFAULT_KC)
    mb = P.MetaBinder(p)
    demangled = {}
    for addr, names in mb.syms.items():
        for n in names:
            if n.startswith('__ZN') and n.endswith('gMetaClassE'):
                nm = _demangle_gm(n)
                if nm:
                    demangled[addr] = nm
                    break
    return demangled, mb


def main():
    db = json.loads(DB.read_text())
    kexts = db['kexts']
    total = db.get('totals', {})

    records = []
    gm2class = {}
    for bid, rows in kexts.items():
        for r in rows:
            r = dict(r)
            r['_kext'] = bid
            records.append(r)
            gm = hexint(r.get('gmetaclass'))
            if gm:
                gm2class.setdefault(gm, []).append(r['name'])

    kgm, mb = kernel_gm_names()

    for r in records:
        sg = hexint(r.get('super_gm'))
        r['_super_gm'] = sg
        if sg is None:
            r['_super'] = None
        elif sg in gm2class:
            r['_super'] = sorted(set(gm2class[sg]))[0]
        elif sg in kgm:
            r['_super'] = kgm[sg]
        else:
            r['_super'] = None

    # Recover alloc() for records that lack an alloc dict via MetaClass vtable
    # slot13:
    #   * 18 no-vtable abstract classes -> `mov x0,#0; ret`
    #   * 6 large classes (classSize > 0xffff) -> `movz w1,#lo; movk w1,#hi,lsl#16; bl new`
    _p = mb.p

    def _seg_bounds(v):
        for s in _p.segs:
            if s['va'] <= v < s['va'] + s['size']:
                return s['va'], s['va'] + s['size']
        return 0, 0

    for r in records:
        if r.get('alloc'):
            continue
        mv = hexint(r.get('meta_vtable'))
        if not mv:
            continue
        t = _p.relocs.get(mv + 13 * 8)
        if not t:
            continue
        lo, hi = _seg_bounds(t)
        if not lo:
            continue
        kind, _ = mb.alloc_kind(t, int(r.get('size') or 0), lo, hi)
        if kind:
            r['alloc'] = dict(slot=13, fn=hex(t), kind=kind)

    records.sort(key=lambda r: (-int(r.get('size') or 0),
                                r['name'].lower(), r['_kext']))

    wb = Workbook()
    ws = wb.active
    ws.title = 'Classes'

    headers = [
        ('#', 7),
        ('ClassName', 44),
        ('classSize (bytes)', 15),
        ('classSize (hex)', 13),
        ('Superclass', 34),
        ('Kext bundle id', 46),
        ('Vtable slots', 11),
        ('Alloc', 10),
        ('Vtable base', 18),
        ('Vtable end', 18),
        ('slot7 = getMetaClass', 15),
        ('MetaClass vtable', 18),
        ('gMetaClass', 18),
        ('super gMetaClass', 18),
        ('alloc() fn', 18),
        ('MetaClass ctor fn', 18),
    ]
    ws.append([h for h, _ in headers])
    for ci, (_, w) in enumerate(headers, 1):
        c = ws.cell(row=1, column=ci)
        c.fill = HDR_FILL
        c.font = HDR_FONT
        c.alignment = Alignment(horizontal='center', vertical='center')
        ws.column_dimensions[get_column_letter(ci)].width = w
    ws.row_dimensions[1].height = 22

    for rank, r in enumerate(records, 1):
        size = int(r.get('size') or 0)
        alloc = r.get('alloc') or {}
        vt = r.get('vtable_base')
        vals = [
            rank,
            r['name'],
            size,
            hex(size),
            r['_super'] if r['_super'] else (
                '?' + hex(r['_super_gm']) if r['_super_gm'] else None),
            r['_kext'],
            r.get('slots'),
            alloc.get('kind') if alloc else None,
            vt,
            r.get('vtable_end'),
            'yes' if r.get('slot7_is_getMetaClass') else '',
            r.get('meta_vtable'),
            r.get('gmetaclass'),
            r.get('super_gm'),
            alloc.get('fn') if alloc else None,
            r.get('ctor'),
        ]
        ws.append(vals)
        row = ws.max_row
        ws.cell(row=row, column=3).number_format = '#,##0'
        for ci in (4, 9, 10, 12, 13, 14, 15, 16):
            if ws.cell(row=row, column=ci).value:
                ws.cell(row=row, column=ci).font = MONO

    last = ws.max_row
    tab = Table(displayName='OSMetaClasses',
                ref=f'A1:{get_column_letter(len(headers))}{last}')
    tab.tableStyleInfo = TableStyleInfo(name='TableStyleMedium2',
                                        showRowStripes=True,
                                        showColumnStripes=False)
    ws.add_table(tab)
    ws.freeze_panes = 'C2'
    ws.sheet_view.zoomScale = 95

    # ---------------- NoVtable / AGXG10P-NoVtable sheets ----------------
    nv_headers = [
        ('#', 7), ('ClassName', 34), ('classSize (bytes)', 15),
        ('classSize (hex)', 13), ('Superclass', 30), ('Kext bundle id', 36),
        ('gMetaClass', 18), ('MetaClass vtable', 18),
        ('MetaClass ctor fn', 18), ('Alloc', 10), ('alloc() fn', 18),
    ]

    def add_list_sheet(sheet_name, table_name, subset, note):
        if not subset:
            return
        sh = wb.create_sheet(sheet_name)
        sh.append([h for h, _ in nv_headers])
        for ci, (_, w) in enumerate(nv_headers, 1):
            c = sh.cell(row=1, column=ci)
            c.fill = HDR_FILL
            c.font = HDR_FONT
            c.alignment = Alignment(horizontal='center', vertical='center')
            sh.column_dimensions[get_column_letter(ci)].width = w
        sh.row_dimensions[1].height = 22
        for i, r in enumerate(subset, 1):
            size = int(r.get('size') or 0)
            alloc = r.get('alloc') or {}
            sh.append([i, r['name'], size, hex(size),
                       r['_super'] or ('?' + hex(r['_super_gm']) if r['_super_gm'] else None),
                       r['_kext'], r.get('gmetaclass'), r.get('meta_vtable'),
                       r.get('ctor'), alloc.get('kind'), alloc.get('fn')])
            row = sh.max_row
            sh.cell(row=row, column=3).number_format = '#,##0'
            for ci in (4, 7, 8, 9, 11):
                if sh.cell(row=row, column=ci).value:
                    sh.cell(row=row, column=ci).font = MONO
        sh.freeze_panes = 'C2'
        tab = Table(displayName=table_name,
                    ref=f'A1:{get_column_letter(len(nv_headers))}{sh.max_row}')
        tab.tableStyleInfo = TableStyleInfo(name='TableStyleMedium2',
                                            showRowStripes=True,
                                            showColumnStripes=False)
        sh.add_table(tab)
        sh.cell(row=sh.max_row + 2, column=1, value=note).font = Font(
            italic=True, size=9, color='666666')
        return sh

    novt = [r for r in records if not r.get('vtable_base')]
    add_list_sheet('NoVtable', 'NoVtableClasses', novt,
                   f"共 {len(novt)} 个类：无实例 vtable（slot13 alloc()=abstract：mov x0,#0; ret；"
                   f"17 个在 com.apple.AGXG10P，1 个在 com.apple.driver.AppleBCMWLANCore）")
    agx_novt = [r for r in novt if r['_kext'] == 'com.apple.AGXG10P']
    add_list_sheet('AGXG10P-NoVtable', 'AGXG10PNoVtableClasses', agx_novt,
                   f"共 {len(agx_novt)} 个类：com.apple.AGXG10P 中无实例 vtable 的类"
                   f"（该 kext 共 75 个类，另 58 个有 vtable）")

    # ---------------- AGXG10P-All sheet (75 classes, full columns) ----------------
    agx_all = [r for r in records if r['_kext'] == 'com.apple.AGXG10P']
    ga = wb.create_sheet('AGXG10P-All')
    ga.append([h for h, _ in headers])
    for ci, (_, w) in enumerate(headers, 1):
        c = ga.cell(row=1, column=ci)
        c.fill = HDR_FILL
        c.font = HDR_FONT
        c.alignment = Alignment(horizontal='center', vertical='center')
        ga.column_dimensions[get_column_letter(ci)].width = w
    ga.row_dimensions[1].height = 22
    for rank, r in enumerate(agx_all, 1):
        size = int(r.get('size') or 0)
        alloc = r.get('alloc') or {}
        ga.append([
            rank, r['name'], size, hex(size),
            r['_super'] or ('?' + hex(r['_super_gm']) if r['_super_gm'] else None),
            r['_kext'], r.get('slots'), alloc.get('kind') if alloc else None,
            r.get('vtable_base'), r.get('vtable_end'),
            'yes' if r.get('slot7_is_getMetaClass') else '',
            r.get('meta_vtable'), r.get('gmetaclass'), r.get('super_gm'),
            alloc.get('fn') if alloc else None, r.get('ctor'),
        ])
        row = ga.max_row
        ga.cell(row=row, column=3).number_format = '#,##0'
        for ci in (4, 9, 10, 12, 13, 14, 15, 16):
            if ga.cell(row=row, column=ci).value:
                ga.cell(row=row, column=ci).font = MONO
    ga.freeze_panes = 'C2'
    ga.sheet_view.zoomScale = 95
    gtab = Table(displayName='AGXG10PAllClasses',
                 ref=f'A1:{get_column_letter(len(headers))}{ga.max_row}')
    gtab.tableStyleInfo = TableStyleInfo(name='TableStyleMedium2',
                                         showRowStripes=True,
                                         showColumnStripes=False)
    ga.add_table(gtab)
    ga.cell(row=ga.max_row + 2, column=1,
            value=f"共 {len(agx_all)} 个类：com.apple.AGXG10P 全部类"
                  f"（{sum(1 for r in agx_all if r.get('vtable_base'))} 个有实例 vtable，"
                  f"{sum(1 for r in agx_all if not r.get('vtable_base'))} 个无实例 vtable）"
            ).font = Font(italic=True, size=9, color='666666')

    # ---------------- Smallest-3 sheet (the 3 smallest AGXG10P classes) ----------------
    small_names = ('AGXCommandQueuePMConfig', 'AGXMTLCounterSampler',
                   'AGXParameterBufferBlock')
    small3 = [r for r in records if r['name'] in small_names]
    sm = wb.create_sheet('Smallest-3')
    sm.append([h for h, _ in headers])
    for ci, (_, w) in enumerate(headers, 1):
        c = sm.cell(row=1, column=ci)
        c.fill = HDR_FILL
        c.font = HDR_FONT
        c.alignment = Alignment(horizontal='center', vertical='center')
        sm.column_dimensions[get_column_letter(ci)].width = w
    sm.row_dimensions[1].height = 22
    for rank, r in enumerate(small3, 1):
        size = int(r.get('size') or 0)
        alloc = r.get('alloc') or {}
        kind = alloc.get('kind') if alloc else r.get('alloc_hint')
        sm.append([
            rank, r['name'], size, hex(size),
            r['_super'] or ('?' + hex(r['_super_gm']) if r['_super_gm'] else None),
            r['_kext'], r.get('slots'), kind,
            r.get('vtable_base'), r.get('vtable_end'),
            'yes' if r.get('slot7_is_getMetaClass') else '',
            r.get('meta_vtable'), r.get('gmetaclass'), r.get('super_gm'),
            alloc.get('fn') if alloc else None, r.get('ctor'),
        ])
        row = sm.max_row
        sm.cell(row=row, column=3).number_format = '#,##0'
        for ci in (4, 9, 10, 12, 13, 14, 15, 16):
            if sm.cell(row=row, column=ci).value:
                sm.cell(row=row, column=ci).font = MONO
    sm.freeze_panes = 'C2'
    stab = Table(displayName='Smallest3Classes',
                 ref=f'A1:{get_column_letter(len(headers))}{sm.max_row}')
    stab.tableStyleInfo = TableStyleInfo(name='TableStyleMedium2',
                                         showRowStripes=True,
                                         showColumnStripes=False)
    sm.add_table(stab)
    sm.cell(row=sm.max_row + 2, column=1,
            value="共 3 个类：com.apple.AGXG10P 中最小的 3 个类"
                  "（AGXCommandQueuePMConfig 40B、AGXMTLCounterSampler 40B、"
                  "AGXParameterBufferBlock 16B）"
            ).font = Font(italic=True, size=9, color='666666')

    # ---------------- Summary sheet ----------------
    s = wb.create_sheet('Summary')
    s.column_dimensions['A'].width = 44
    s.column_dimensions['B'].width = 16
    s.column_dimensions['C'].width = 16
    s.column_dimensions['D'].width = 16

    def title(cell, text):
        s[cell] = text
        s[cell].font = Font(bold=True, size=13, color='1F3864')

    def head(row, cols):
        for i, v in enumerate(cols, 1):
            c = s.cell(row=row, column=i, value=v)
            c.fill = HDR_FILL
            c.font = HDR_FONT
            c.alignment = Alignment(horizontal='center')

    title('A1', 'OSMetaClass 类数据库（iPhone X / iOS 16.5 20F66 kernelcache）')
    s['A2'] = f"generated {datetime.now():%Y-%m-%d %H:%M}  |  source: OSMetaClass-db.json"
    s['A2'].font = Font(italic=True, size=9, color='666666')

    n_vt = sum(1 for r in records if r.get('vtable_base'))
    n_ok = sum(1 for r in records if r.get('slot7_is_getMetaClass'))
    n_abstract = sum(1 for r in records if (r.get('alloc') or {}).get('kind') == 'abstract')
    n_conc = sum(1 for r in records if (r.get('alloc') or {}).get('kind') == 'concrete')
    n_super_ok = sum(1 for r in records if r['_super'])

    head(4, ['指标 Metric', '值 Value'])
    stats = [
        ('类记录总数 Total classes', len(records)),
        ('kext 数 Kexts with classes', len(kexts)),
        ('唯一 gMetaClass', len(gm2class)),
        ('已有实例 vtable', n_vt),
        ('无实例 vtable', len(records) - n_vt),
        ('slot7=getMetaClass 校验通过', n_ok),
        ('alloc 类型 = concrete', n_conc),
        ('alloc 类型 = abstract', n_abstract),
        ('alloc 类型 = 未识别', len(records) - n_conc - n_abstract),
        ('父类名称已解析', n_super_ok),
        ('最大 classSize (bytes)', max(int(r['size']) for r in records)),
        ('最小 classSize (bytes)', min(int(r['size']) for r in records)),
        ('classSize 中位数 (bytes)', sorted(int(r['size']) for r in records)[len(records) // 2]),
    ]
    for i, (k, v) in enumerate(stats, 5):
        s.cell(row=i, column=1, value=k)
        c = s.cell(row=i, column=2, value=v)
        c.alignment = Alignment(horizontal='right')

    row = 5 + len(stats) + 1
    title(f'A{row}', 'classSize 分布 (bytes)')
    row += 1
    head(row, ['区间 Range', '类数量', '占比'])
    buckets = [(0, 0x40, '<= 0x40'), (0x40, 0x100, '0x41 - 0x100'),
               (0x100, 0x400, '0x101 - 0x400'), (0x400, 0x1000, '0x401 - 0x1000'),
               (0x1000, 0x4000, '0x1001 - 0x4000'), (0x4000, 0x10000, '0x4001 - 0x10000'),
               (0x10000, 1 << 30, '> 0x10000')]
    for lo, hi, label in buckets:
        n = sum(1 for r in records if lo < int(r['size']) <= hi) if lo else \
            sum(1 for r in records if int(r['size']) <= hi)
        row += 1
        s.cell(row=row, column=1, value=label)
        s.cell(row=row, column=2, value=n).alignment = Alignment(horizontal='right')
        c = s.cell(row=row, column=3, value=n / len(records))
        c.number_format = '0.0%'
        c.alignment = Alignment(horizontal='right')

    row += 2
    title(f'A{row}', '类最多的 kext (Top 15)')
    row += 1
    head(row, ['Kext bundle id', '类数量', '最大 classSize (bytes)'])
    by_kext = {}
    for r in records:
        by_kext.setdefault(r['_kext'], []).append(int(r['size']))
    for bid, sizes in sorted(by_kext.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:15]:
        row += 1
        s.cell(row=row, column=1, value=bid)
        s.cell(row=row, column=2, value=len(sizes)).alignment = Alignment(horizontal='right')
        c = s.cell(row=row, column=3, value=max(sizes))
        c.number_format = '#,##0'
        c.alignment = Alignment(horizontal='right')

    row += 2
    title(f'A{row}', '最大的 20 个类')
    row += 1
    head(row, ['ClassName', 'classSize (bytes)', 'Kext bundle id'])
    for r in records[:20]:
        row += 1
        s.cell(row=row, column=1, value=r['name'])
        c = s.cell(row=row, column=2, value=int(r['size']))
        c.number_format = '#,##0'
        c.alignment = Alignment(horizontal='right')
        s.cell(row=row, column=3, value=r['_kext'])

    wb.save(OUT)
    print('wrote', OUT, OUT.stat().st_size, 'bytes')
    print('classes', len(records), 'vtable', n_vt, 'slot7ok', n_ok,
          'abstract', n_abstract, 'concrete', n_conc,
          'super_resolved', n_super_ok, '/', len(records))
    print('top5:')
    for r in records[:5]:
        print('  %8d  %-40s %s' % (int(r['size']), r['name'], r['_kext']))
    print('bottom3:')
    for r in records[-3:]:
        print('  %8d  %-40s %s' % (int(r['size']), r['name'], r['_kext']))
    unresolved = [r for r in records if not r['_super']]
    if unresolved:
        print('unresolved super:', len(unresolved),
              Counter(hex(r['_super_gm']) for r in unresolved).most_common(8))


if __name__ == '__main__':
    main()
