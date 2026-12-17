#!/usr/bin/env python3
"""Derive the iOS 16.5 (20F66) IOMobileFramebufferLegacy display ABI record.

Reads the prelink class DB + kernelcache (through prelink_decode) and writes:

  * legacy-display-cupid-8796.json        fixture-style record (338 slots)
  * /opt/hackios-native/tools/display-8796-abi.json   full annotated record
  * /opt/hackios-native/tools/IOMobileFramebufferLegacy-8796-vtable.txt
  * UniXNU/profiles/os/ios-16.5-20F66/abi/original-classes.json

All 338 vtable slots come from _PrelinkLinkKASLROffsets; own-slot semantics
come from strings referenced by the slot function (adrp/add -> __cstring) and
from function shapes.  Method names are only emitted when there is direct
evidence (string / shape / pure anchor / cross-version anchor); the rest stay
opaque.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path('/mnt/c/Users/Admin/WorkBuddy/2026-12-04-13-54-03')
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'UniXNU' / 'kits' / 'XnuPrelink'))
import prelink_decode as P  # noqa: E402
sys.path.insert(0, str(ROOT / 'UniXNU' / 'kits' / 'XnuPrelink'))
import kc_image  # noqa: E402

DB = Path('/opt/hackios-native/tools/OSMetaClass-db.json')
BUNDLE = 'com.apple.iokit.IOMobileGraphicsFamily'
CLASS = 'IOMobileFramebufferLegacy'
OUT_FIXTURE = ROOT / 'UniXNU-cupid/scripts/legacy-display-cupid-8796.json'
OUT_ABI = Path('/opt/hackios-native/tools/display-8796-abi.json')
OUT_TXT = Path('/opt/hackios-native/tools/IOMobileFramebufferLegacy-8796-vtable.txt')
OUT_PROFILE = ROOT / 'UniXNU/profiles/os/ios-16.5-20F66/abi/original-classes.json'

PURE_TARGET = 0xfffffff00770e790

# slot -> [(method_name, evidence, note)]
METHODS = {
    21: [('init', 'signature', 'virtual bool IOMobileFramebufferLegacy::init(OSDictionary *)')],
    44: [('setProperties', 'signature', 'virtual IOReturn IOMobileFramebufferLegacy::setProperties(OSObject *)')],
    86: [('start', 'signature', 'virtual bool IOMobileFramebufferLegacy::start(IOService *)')],
    87: [('stop', 'signature', 'virtual void IOMobileFramebufferLegacy::stop(IOService *)')],
    141: [('newUserClient', 'string', '"%s: newUserClient(%d)"; slot 141 in 21H461/24A446')],
    177: [('isLayerValidForSwap', 'string', 'bool IOMobileFramebufferLegacy::isLayerValidForSwap(uint32_t, IOMFBSwapIORequest *)'),
          ('record_swap_info_gated', 'string', 'void ...::record_swap_info_gated(IOMFBSwapIORequest *, IOMFBSwapCompletionState)')],
    178: [('swap_submit', 'signature', 'virtual IOMFBStatus IOMobileFramebufferLegacy::swap_submit(IOMFBSwap *, IOUserClient *)')],
    184: [('isMainDisplay', 'shape', 'reads bytes this+0x1522 / this+0x152b, returns bool; slot 184 in 21H461 too')],
    188: [('getDotPitch', 'string', 'property "dot-pitch"; IOReturn (IOMobileFramebufferLegacy::getDotPitch(uint32_t *)) in 21H461 slot 188')],
    190: [('get_HDCP_downstream_state_gated', 'signature', 'IOReturn ...::get_HDCP_downstream_state_gated(UpstreamHeader *)')],
    191: [('hdcp_send_request_gated', 'signature', 'IOReturn ...::hdcp_send_request_gated(const uint8_t *, size_t, IOMFBNotifyRequestArgs *)')],
    192: [('hdcp_get_reply', 'signature', 'virtual IOMFBStatus ...::hdcp_get_reply(IOMemoryMap *, size_t *)')],
    194: [('get_protection_options_gated', 'signature', 'IOReturn ...::get_protection_options_gated(uint64_t *)')],
    201: [('get_color_remap_mode', 'signature', 'virtual IOMFBStatus ...::get_color_remap_mode(DisplayColorRemapMode *) const')],
    202: [('get_color_remap_mode', 'signature', 'same signature')],
    203: [('get_color_remap_mode', 'signature', 'same signature')],
    204: [('get_color_remap_mode', 'signature', 'same signature')],
    205: [('get_color_remap_mode', 'signature', 'same signature')],
    206: [('get_color_remap_mode', 'signature', 'same signature')],
    212: [('supportedFrameInfo', 'pure-anchor', 'pure slot; 21H461 slot 213 / 24A446 slot 216 are supportedFrameInfo=0')],
    213: [('crc_notify', 'string', '%s: crc_notify(%p, %p, %d, %x, %x)')],
    214: [('powerstate_notify', 'string', '%s: powerstate_notify(%p, %p, %d)')],
    215: [('label_performance_statistics', 'label', 'function references property "PerformanceStatistics" (descriptive label)')],
    231: [('fetchASGCoeffs', 'signature', 'static bool ...::fetchASGCoeffs(RenderingScalerAttributes *, double)')],
    232: [('get_color_remap_mode', 'signature', 'same signature')],
    233: [('get_color_remap_mode', 'signature', 'same signature')],
    234: [('fetchASGCoeffs', 'signature', 'same signature')],
    235: [('fetchASGCoeffs', 'signature', 'same signature')],
    236: [('fetchASGCoeffs', 'signature', 'same signature')],
    237: [('fetchASGCoeffs', 'signature', 'same signature')],
    241: [('disp_has_no_clients_gated', 'signature', 'void ...::disp_has_no_clients_gated()'),
          ('setSystemConsoleMode_gated', 'string', 'void ...::setSystemConsoleMode_gated(bool)'),
          ('swap_wait_gated', 'string', '"swap_wait_gated blocked for more than 5 seconds"')],
    246: [('getDisplayDimensions', 'shape', 'if (x1) *x1 = this+0x1458; if (x2) *x2 = this+0x145c')],
    254: [('hotPlug_notify_gated', 'signature', 'virtual void ...::hotPlug_notify_gated(uint64_t)')],
    271: [('get_timing_attributes_gated', 'call-graph', 'called by setDisplayRefreshProperties (slot 287); "%s: get_timing_attributes_gated failed"')],
    278: [('readDataInEDT', 'signature', 'static bool ...::readDataInEDT(IOService *, bool, const char *, const ...)')],
    285: [('create_default_fb_surface', 'string', '"create_default_fb_surface" / "PurpleGfxMem" / getMemoryRegion / layout_buffers')],
    287: [('setDisplayRefreshProperties', 'signature', 'bool ...::setDisplayRefreshProperties()')],
    289: [('label_swap_layer_config', 'label', 'layer fields src_buffer_Id/src_stride/src_*/dst_*/format/rotation/layer0 (descriptive label)')],
    301: [('reprogramDisplayWithDummySwapAPT_gated', 'signature', 'IOReturn ...::reprogramDisplayWithDummySwapAPT_gated(...)')],
    304: [('label_display_settings', 'label', 'panel settings keys ModeBlm/SWSTemp/darkBoot/... (descriptive label)')],
    308: [('label_swap_info_report', 'label', 'IOReport-style swap state keys (Current Display/Pending Swap/Swap Queue/Last Swaps Array) (descriptive label)')],
    311: [('setActive', 'string', 'property "setActive"')],
    319: [('label_canvas_resize', 'label', '"IOMFB: resizing canvas: %d %d" (descriptive label)')],
    323: [('isDevice', 'signature', 'bool ...::isDevice(char *)'),
          ('getCurrentActiveRegions_gated', 'string', 'getCurrentActiveRegions_gated(uint32_t, const IOMFBRect **)')],
    324: [('updateBufferMappingCount_gated', 'signature', 'IOReturn ...::updateBufferMappingCount_gated(bool)')],
    330: [('clear_up_swap_queue_gated', 'signature', 'virtual void ...::clear_up_swap_queue_gated()')],
    333: [('surface_complete', 'signature', 'void ...::surface_complete(IOMFBDisplayedData *, uint32_t)'),
          ('spinner_surface_alloc', 'string', 'IOReturn ...::spinner_surface_alloc(IOSurface **)')],
    337: [('hotPlug_notify', 'string', '%s: hotPlug_notify(%p, %p, %d)')],
}

FIELDS = {
    'display_width': (0x1458, 'getDisplayDimensions (slot 246) loads w from this+0x1458'),
    'display_height': (0x145C, 'getDisplayDimensions (slot 246) loads w from this+0x145c'),
    'main_display_flag_a': (0x1522, 'isMainDisplay (slot 184) reads byte this+0x1522'),
    'main_display_flag_b': (0x152B, 'isMainDisplay (slot 184) reads byte this+0x152b'),
}

PROBABLE_FIELDS = {
    'vsync_clients': (0x1320, '24A446 relative layout width-0x138; loaded by swap_info_report (308) and '
                               'clear_up_swap_queue_gated (330)'),
    'surface_root': (0x13A8, '24A446 relative layout width-0xb0; loaded by swap_submit (178), '
                             'create_default_fb_surface (285), surface_complete (333), disp_has_no_clients (241)'),
    'default_surface': (0x13C0, '24A446 relative layout width-0x98; loaded/stored by swap_submit (178), '
                                 'create_default_fb_surface (285), surface_complete (333, clears with xzr)'),
}

# pure slots in the sibling 21H461 / 24A446 builds, used as cross-version anchors
PURE_21H461 = [211, 213, 245, 246, 306, 307, 337, 338, 345]
PURE_24A446 = [214, 216, 257, 258, 324, 325, 358, 359, 366]

# named methods of the 24A446 fixture and the 21H461 recipe (context only)
METHODS_24A446 = {
    'isMainDisplay': 186, 'getDotPitch': 190, 'supportedFrameInfo': 216,
    'getDisplayDimensions': 261, 'startHardware': 305, 'kickSwapQueue': 307,
    'completeCurrentSwap': 312, 'validateSwap': 313, 'getRefreshAttributes': 319,
    'collectCompletionReports': 358, 'applyStateRequest': 375,
    'create_default_fb_surface': 316, 'cancelSwapsAfterTimeout': 366,
}
METHODS_21H461 = {
    'isMainDisplay': 184, 'getDotPitch': 188, 'supportedFrameInfo': 213,
    'getDisplayDimensions': 249, 'startHardware': 288, 'kickSwapQueue': 290,
    'completeCurrentSwap': 295, 'validateSwap': 296, 'getRefreshAttributes': 301,
    'collectCompletionReports': 337, 'applyStateRequest': 354,
}


def load_db():
    db = json.loads(DB.read_text())
    recs = {}
    for bid, rows in db['kexts'].items():
        for r in rows:
            r = dict(r)
            r['_kext'] = bid
            recs.setdefault(r['name'], r)
    return recs


def pure_slots_of(p, rec):
    base = int(rec['vtable_base'], 16)
    n = rec['slots']
    return [i for i in range(n) if p.relocs.get(base + i * 8) == PURE_TARGET]


def main():
    recs = load_db()
    r = recs[CLASS]
    p = P.PrelinkImage(P.DEFAULT_KC)
    mb = P.MetaBinder(p)
    kc_sha = hashlib.sha256(p.data).hexdigest()
    base = int(r['vtable_base'], 16)
    n = int(r['slots'])
    ksegs = p.kext_segments(BUNDLE)
    code_segs = [(s['va'], s['va'] + s['filesize']) for s in ksegs
                 if s['name'] in P.CODE_SEGS and s['filesize']]

    def in_kext_code(v):
        return any(a <= v < b for a, b in code_segs)

    own_addrs = sorted(set(p.relocs[base + i * 8] for i in range(n)
                           if p.relocs.get(base + i * 8) and in_kext_code(p.relocs[base + i * 8])))
    addr2slots = {}
    for i in range(n):
        t = p.relocs.get(base + i * 8)
        if t and in_kext_code(t):
            addr2slots.setdefault(t, []).append(i)

    # ---- strings referenced by each own slot function (adrp/add -> cstring) ----
    st = next(s for s in ksegs if s['name'] == '__TEXT')
    off = p.va2off(st['va'], 1)
    blob = p.data[off:off + st['filesize']]
    strs = {}
    i = 0
    while i < len(blob):
        j = blob.find(b'\0', i)
        if j < 0:
            j = len(blob)
        raw = blob[i:j]
        if len(raw) >= 4 and all(32 <= c < 127 for c in raw):
            strs[st['va'] + i] = raw.decode()
        i = j + 1

    import bisect

    def fn_of(pc):
        k = bisect.bisect_right(own_addrs, pc) - 1
        if k < 0:
            return None
        a = own_addrs[k]
        end = own_addrs[k + 1] if k + 1 < len(own_addrs) else a + 0x4000
        return a if a <= pc < end else None

    fn_strings = {}
    for a, b in code_segs:
        off = p.va2off(a, 1)
        code = p.data[off:off + (b - a)]
        _, refs, _ = kc_image.scan(code, a)
        for here, target, kind in refs:
            if target in strs:
                fn = fn_of(here)
                if fn is not None:
                    fn_strings.setdefault(fn, set()).add(strs[target])

    # ---- slot table ----
    pure_slots = pure_slots_of(p, r)
    slots = []
    txt = []
    txt.append('%s :: %s  kernelcache %s' % (BUNDLE, CLASS, kc_sha))
    txt.append('vtable %#x .. %#x  slots=%d  size=%#x  meta_class=%s  pure=%d'
               % (base, base + n * 8, n, int(r['size']), r['gmetaclass'], len(pure_slots)))
    txt.append('')
    for i in range(n):
        t = p.relocs.get(base + i * 8)
        row = {'slot': i, 'target': hex(t) if t else None, 'kind': 'missing'}
        if t is not None:
            if t == PURE_TARGET:
                row['kind'] = 'pure'
            elif in_kext_code(t):
                row['kind'] = 'own'
                ss = sorted(fn_strings.get(t, set()), key=len)
                row['strings'] = ss
            else:
                row['kind'] = 'kernel'
                syms = mb.syms.get(t) or []
                row['symbols'] = syms
            if i in METHODS:
                row['methods'] = [{'name': nm, 'evidence': ev, 'note': nt} for nm, ev, nt in METHODS[i]]
        slots.append(row)
        lab = ''
        if row.get('methods'):
            lab = ','.join(m['name'] for m in row['methods'])
        elif row['kind'] == 'pure':
            lab = '<pure_virtual>'
        elif row['kind'] == 'kernel':
            lab = ';'.join(row.get('symbols', [])[:2])
        elif row['kind'] == 'own':
            ss = row.get('strings', [])
            lab = ' | '.join(ss[:3])[:140]
        txt.append('%3d %-16s %-6s %s' % (i, row['target'], row['kind'], lab))

    # ---- bindings / checks ----
    bindings = {
        'meta_class': hex(int(r['gmetaclass'], 16)),
        'meta_class_vtable': hex(int(r['meta_vtable'], 16)),
        'vtable': hex(base),
        'ctor_c2': '0xfffffff005c0dbbc',
        'dtor_d2': '0xfffffff005c0db88',
        'meta_ctor': hex(int(r['ctor'], 16)),
        'slot0_ctor': hex(p.relocs[base]),
        'slot1_dtor': hex(p.relocs[base + 8]),
        'getMetaClass': hex(p.relocs[base + 7 * 8]),
        'alloc': hex(int(r['alloc']['fn'], 16)),
    }
    checks = []
    for key in ('vtable', 'getMetaClass', 'alloc', 'ctor_c2', 'dtor_d2', 'meta_ctor'):
        try:
            va = int(bindings[key], 16)
            checks.append([bindings[key], p.read(va, 16).hex()])
        except ValueError:
            pass

    # ---- fixture-style record ----
    fixture = {
        'kernelcache_sha256': kc_sha,
        'collection_slide': '0x0',
        'vtable': hex(base),
        'instance_size': hex(int(r['size'])),
        'slots': [[hex(p.relocs[base + i * 8]), '0x0'] for i in range(n)],
        'methods': {},
        'leaves': pure_slots,
        'bindings': bindings,
        'checks': checks,
        'fields': {k: hex(v[0]) for k, v in FIELDS.items()},
        'fields_probable': {k: hex(v[0]) for k, v in PROBABLE_FIELDS.items()},
        'pure_slots': pure_slots,
        'base_slots': 168,
        'notes': {
            'diversity': '0x0: iOS16 prelink pointers carry no chained-fixup diversity',
            'methods': 'only methods with direct 8796 evidence; see display-8796-abi.json',
        },
    }
    method_slots = {}
    for slot, ms in METHODS.items():
        for nm, ev, nt in ms:
            method_slots.setdefault(nm, []).append(slot)
    fixture['methods'] = {nm: sl[0] for nm, sl in method_slots.items()}
    fixture['method_slots'] = method_slots

    # ---- full annotated record ----
    abi = {
        'schema': 'unixnu.display-abi.20F66.v1',
        'kernelcache_sha256': kc_sha,
        'bundle': BUNDLE,
        'class': CLASS,
        'instance_size': hex(int(r['size'])),
        'vtable': hex(base),
        'vtable_end': hex(int(r['vtable_end'], 16)),
        'slots': n,
        'base_slots': 168,
        'meta_class': r['gmetaclass'],
        'meta_class_vtable': r['meta_vtable'],
        'meta_ctor': r['ctor'],
        'alloc': r['alloc'],
        'pure_virtual': hex(PURE_TARGET),
        'pure_slots': pure_slots,
        'pure_slots_21H461': PURE_21H461,
        'pure_slots_24A446': PURE_24A446,
        'methods': {nm: {'slots': sl, 'fn': [hex(p.relocs[base + s * 8]) for s in sl],
                         'evidence': METHODS[sl[0]][0][1], 'note': METHODS[sl[0]][0][2]}
                    for nm, sl in method_slots.items()},
        'fields': {k: {'offset': hex(v[0]), 'evidence': v[1]} for k, v in FIELDS.items()},
        'fields_probable': {k: {'offset': hex(v[0]), 'evidence': v[1]} for k, v in PROBABLE_FIELDS.items()},
        'bindings': bindings,
        'checks': checks,
        'slot_table': slots,
        'cross_version_24A446': {
            'note': '24A446/21H461 method slots are NOT slot-compatible with 20F66; '
                    'pure-slot anchors only. See DISPLAY-ABI-8796-20F66.md.',
            'methods_24A446': METHODS_24A446,
            'methods_21H461': METHODS_21H461,
        },
    }

    OUT_FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    OUT_FIXTURE.write_text(json.dumps(fixture, indent=1) + '\n')
    OUT_ABI.write_text(json.dumps(abi, indent=1) + '\n')
    OUT_TXT.write_text('\n'.join(txt) + '\n')

    classes = {
        CLASS: {
            'bundle': BUNDLE,
            'size': hex(int(r['size'])),
            'vtable': hex(base),
            'slots': n,
            'base_slots': 168,
            'meta_class': r['gmetaclass'],
            'constructor': bindings['ctor_c2'],
            'destructor': bindings['dtor_d2'],
            'pure_virtual': hex(PURE_TARGET),
            'slot': {nm: sl[0] for nm, sl in method_slots.items()},
            'method_slots': method_slots,
            'pure_slots': pure_slots,
            'field': {k: hex(v[0]) for k, v in FIELDS.items()},
            'field_probable': {k: hex(v[0]) for k, v in PROBABLE_FIELDS.items()},
        },
    }
    for nm in ('IOMFBSwapIORequest', 'IOSurface', 'IOHIDDevice'):
        rr = recs.get(nm)
        if not rr or not rr.get('vtable_base'):
            continue
        ps = pure_slots_of(p, rr)
        ent = {
            'bundle': rr.get('_kext') or ('com.apple.iokit.IOSurface' if nm == 'IOSurface'
                                          else 'com.apple.iokit.IOHIDFamily' if nm == 'IOHIDDevice'
                                          else BUNDLE),
            'size': hex(int(rr['size'])),
            'vtable': rr['vtable_base'],
            'slots': rr['slots'],
            'meta_class': rr['gmetaclass'],
            'meta_ctor': rr['ctor'],
            'pure_slots': ps,
        }
        if nm == 'IOHIDDevice':
            ent['base_slots'] = 168
        classes[nm] = ent
    profile = {
        'kernelcache_sha256': kc_sha,
        'addresses': 'original kernelcache VAs; no prelink collection slide on 20F66',
        'classes': classes,
    }
    OUT_PROFILE.parent.mkdir(parents=True, exist_ok=True)
    OUT_PROFILE.write_text(json.dumps(profile, indent=1) + '\n')

    print('fixture', OUT_FIXTURE, len(json.dumps(fixture)))
    print('abi', OUT_ABI, len(json.dumps(abi)))
    print('txt', OUT_TXT)
    print('profile', OUT_PROFILE)
    print('methods', len(fixture['methods']), 'pure', pure_slots)


if __name__ == '__main__':
    main()
