# IOMobileFramebufferLegacy ABI — iOS 16.5 / 20F66 (cupid chain A)

Derived 2026-12-17 from the single 20F66 kernelcache (classic prelink
MH_EXECUTE). This is the 8796 counterpart of
`DISPLAY-ABI-CUPID-2026-11-23.md` (24A446) and the 21H461 `gop-abi.json`;
it replaces the "reuse the 24A446 fixture" assumption for the display bring-up.

## Inputs

- `UniXNU/out/ipsw/20F66/kernelcache.decompressed`
  sha256 `e6fa75598f47b5a9460a60913e2ac8e4cd6cd60eb475bb31da65b68ffbcfdad5`
- `com.apple.iokit.IOMobileGraphicsFamily` (kext `__PRELINK_TEXT` 0xfffffff004f67b40,
  `__PLK_TEXT_EXEC` 0xfffffff005bf5000..0xfffffff005c29544,
  `__PLK_DATA_CONST` 0xfffffff006dea780..0xfffffff006df0850).
- OSMetaClass DB `/opt/hackios-native/tools/OSMetaClass-db.json`
  (2347 classes, strict binder in `prelink_decode.py`).

No second 20F66 image exists, so nothing here is cross-validated by a shape
matcher; every claim is grounded in a string reference inside the slot
function, the function shape, or a pure-slot anchor shared with 21H461/24A446.

## Result — IOMobileFramebufferLegacy (8796)

| item | value |
|---|---|
| instance size | `0x1660` (5728) |
| vtable | `0xfffffff006def260` .. `0xfffffff006defcf0`, **338 slots** |
| slot composition | 174 own (kext) + 155 kernel/other-kext + 9 pure |
| gMetaClass | `0xfffffff007a40540` |
| MetaClass vtable | `0xfffffff006defd08` (alloc slot13 = abstract, `0xfffffff005c0dcc4`) |
| MetaClass ctor | `0xfffffff005c0dc6c` (`mov w3,#0x1660`) |
| C2 ctor (candidate) | `0xfffffff005c0dbbc` (takes OSMetaClass*, calls base ctor, stores vtable) |
| D2 dtor (candidate) | `0xfffffff005c0db88` |
| vtable slot0/slot1/slot7 | `0xfffffff005c0dc34` / `0xfffffff005c0dc48` / `0xfffffff005c0dc54` (getMetaClass) |
| pure virtual | `0xfffffff00770e790` (`___cxa_pure_virtual`) |
| pure slots | `[211, 212, 242, 243, 292, 293, 321, 322, 329]` |

### Named methods (8796 evidence)

Evidence: **sig** = function references its own full C++ signature;
**str** = function references the method/property name string;
**shape** = disassembly shape; **pure** = pure-slot anchor; **call** = called
from another named method via vtable; **label** = descriptive label (NOT an
ABI name, do not bind source to it).

| slot | fn | name | evidence |
|---:|---|---|---|
| 21 | 0xfffffff005c0e404 | `init(OSDictionary*)` | sig |
| 44 | 0xfffffff005c19abc | `setProperties(OSObject*)` | sig |
| 86 | 0xfffffff005c0e8cc | `start(IOService*)` | sig |
| 87 | 0xfffffff005c0fff4 | `stop(IOService*)` | sig |
| 141 | 0xfffffff005c10840 | `newUserClient` | str (`newUserClient(%d)`), slot 141 in 21H461/24A446 |
| 177 | 0xfffffff005c159d0 | `isLayerValidForSwap` / `record_swap_info_gated` | str |
| 178 | 0xfffffff005c16930 | `swap_submit(IOMFBSwap*, IOUserClient*)` | sig |
| 184 | 0xfffffff005c14264 | `isMainDisplay` | shape (reads this+0x1522 / +0x152b, bool) |
| 188 | 0xfffffff005c1f128 | `getDotPitch(uint32_t*)` | str `dot-pitch`; 21H461 slot 188 |
| 190 | 0xfffffff005c1e58c | `get_HDCP_downstream_state_gated` | sig |
| 191 | 0xfffffff005c1e8d4 | `hdcp_send_request_gated` | sig |
| 192 | 0xfffffff005c1ed98 | `hdcp_get_reply(IOMemoryMap*, size_t*)` | sig |
| 194 | 0xfffffff005c1e7a4 | `get_protection_options_gated(uint64_t*)` | sig |
| 201-206, 232, 233 | — | `get_color_remap_mode(DisplayColorRemapMode*) const` | sig (8 slots) |
| 212 | 0xfffffff00770e790 | `supportedFrameInfo` (pure) | pure anchor #2 (21H461 213 / 24A446 216) |
| 213 | 0xfffffff005c1dc88 | `crc_notify` | str |
| 214 | 0xfffffff005c1de18 | `powerstate_notify` | str |
| 231, 234-237 | — | `fetchASGCoeffs(RenderingScalerAttributes*, double)` | sig (6 slots) |
| 241 | 0xfffffff005c12c50 | `disp_has_no_clients_gated` / `setSystemConsoleMode_gated` / `swap_wait_gated` | sig + str |
| 246 | 0xfffffff005c267ac | `getDisplayDimensions(uint32_t*, uint32_t*)` | shape (`*x1 = this+0x1458; *x2 = this+0x145c`) |
| 254 | 0xfffffff005c1db10 | `hotPlug_notify_gated(uint64_t)` | sig |
| 271 | 0xfffffff005c26a58 | `get_timing_attributes_gated` | call from 287; wrapper `f(x1,x2)` |
| 278 | 0xfffffff005c19e98 | `readDataInEDT` | sig |
| 285 | 0xfffffff005c1aa10 | `create_default_fb_surface` | str (`create_default_fb_surface`, `PurpleGfxMem`, getMemoryRegion/layout_buffers) |
| 287 | 0xfffffff005c254b4 | `setDisplayRefreshProperties` | sig |
| 301 | 0xfffffff005c24314 | `reprogramDisplayWithDummySwapAPT_gated` | sig |
| 311 | 0xfffffff005c210d0 | `setActive` | str |
| 323 | 0xfffffff005c24bf4 | `isDevice(char*)` / `getCurrentActiveRegions_gated` | sig + str |
| 324 | 0xfffffff005c10e58 | `updateBufferMappingCount_gated(bool)` | sig |
| 330 | 0xfffffff005c11be8 | `clear_up_swap_queue_gated()` | sig |
| 332/333 | 0xfffffff005c1b548/0xfffffff005c1b5a0 | `surface_complete(IOMFBDisplayedData*, uint32_t)` / `spinner_surface_alloc(IOSurface**)` | sig + str |
| 337 | 0xfffffff005c26c80 | `hotPlug_notify` | str |
| 215, 289, 304, 308, 319 | — | descriptive labels only (`label_*`): performance stats, swap layer config, panel settings, swap-info report, canvas resize | label |

### Fields (confirmed)

| field | offset | evidence |
|---|---:|---|
| display_width | `0x1458` | `getDisplayDimensions` (246) loads `w` from `this+0x1458` |
| display_height | `0x145c` | same, `this+0x145c` |
| main_display_flag_a | `0x1522` | `isMainDisplay` (184) reads byte |
| main_display_flag_b | `0x152b` | `isMainDisplay` (184) reads byte |

### Field candidates (probable, not yet runtime-confirmed)

Same relative offsets from `display_width` as the 24A446 fixture (`width-0x138`,
`width-0xb0`, `width-0x98`), and each is accessed by the expected swap methods:

| field | offset | 24A446 relative | accessed by |
|---|---:|---|---|
| vsync_clients | `0x1320` | width-0x138 | `swap_info_report` (308), `clear_up_swap_queue_gated` (330) |
| surface_root | `0x13a8` | width-0xb0 | 178, 285, 333, 241 |
| default_surface | `0x13c0` | width-0x98 | 178, 285, 333 (333 clears it with `xzr`) |

Swap queue `current/head/tail` were **not** found at the 24A446 relative
offsets (`0x12a8/0x12b0/0x12b8` never appear in 178/285/333/308); the queue
code in `swap_submit` (178) uses request-side offsets `0x2d0/0x2d8/0x2e0/0x2e8`
for the tailq links and this-side offsets `0x1308/0x1310/0x13b0` as the
remaining candidates.

## Cross-version position (cannot be reused by slot number)

Pure-slot anchors:

| # | 20F66 (8796) | 21H461 (358) | 24A446 (379) |
|---:|---:|---:|---:|
| 1 | 211 | 211 | 214 |
| 2 | 212 | 213 | 216 |
| 3 | 242 | 245 | 257 |
| 4 | 243 | 246 | 258 |
| 5 | 292 | 306 | 324 |
| 6 | 293 | 307 | 325 |
| 7 | 321 | 337 | 358 |
| 8 | 322 | 338 | 359 |
| 9 | 329 | 345 | 366 |

8796 -> 21H461 offsets are piecewise linear between anchors (+0 / +1 / +3 /
+14 / +16), but 21H461 adds whole method groups in between (e.g. slots
295..305). Named slots prove the drift: 21H461 `startHardware` is slot 288,
while 8796 slot 285 is `create_default_fb_surface`; 21H461 `kickSwapQueue`
(290) / `validateSwap` (296) / `getRefreshAttributes` (301) have no 8796
equivalent at the mapped indices. **Do not** feed the 24A446 fixture or the
21H461 `OriginalLegacyFramebufferABI.h` slot numbers to 8796 sources. 8796
has its own swap surface: `swap_submit` (178), `isLayerValidForSwap` (177),
`swap_wait_gated` (241), `clear_up_swap_queue_gated` (330),
`surface_complete` (333), `reprogramDisplayWithDummySwapAPT_gated` (301),
`setDisplayRefreshProperties` (287) -> `get_timing_attributes_gated` (271).

## Other 8796 classes recorded (`original-classes.json`)

| class | size | vtable | slots | meta_class | pure_slots |
|---|---|---|---:|---|---|
| IOMobileFramebufferLegacy | 0x1660 | 0xfffffff006def260 | 338 | 0xfffffff007a40540 | 9 |
| IOMFBSwapIORequest | 0x978 | 0xfffffff006dede90 | 16 | 0xfffffff007a3c0b0 | — |
| IOSurface | 0x490 | 0xfffffff006d859c0 | 16 | 0xfffffff007a19578 | — |
| IOHIDDevice | 0xd0 | 0xfffffff006cbdc90 | 207 | 0xfffffff007a0d8e0 | [180] |

`IOHIDDevice` has the same size (0xd0) and slot count (207) as 24A446; its
vtable still has to be compared slot-by-slot before any HID fixture reuse.

## Outputs

- `UniXNU-cupid/scripts/legacy-display-cupid-8796.json` — fixture-style record:
  338 slots `[target, "0x0"]` (iOS16 prelink has no chained-fixup diversity),
  `methods` (first slot), `method_slots` (all slots), `pure_slots`, `fields`,
  `bindings`, byte `checks`.
- `UniXNU/profiles/os/ios-16.5-20F66/abi/original-classes.json` — profile
  ABI record for the four classes above.
- `/opt/hackios-native/tools/display-8796-abi.json` — full annotated record
  (per-slot kind, kernel symbols, referenced strings, evidence).
- `/opt/hackios-native/tools/IOMobileFramebufferLegacy-8796-vtable.txt` —
  human-readable 338-slot dump.
- `export_display_abi.py` — regenerates all four from the DB + kernelcache.

## What still has to be done for the 8796 display port

1. Derive the remaining legacy fields (`current_swap`, `pending_head/tail`,
   `vsync_clients`, `default_surface`, `surface_root`) from `swap_submit`
   (178) / `create_default_fb_surface` (285) / `surface_complete` (333).
2. Rewrite the `NativeLegacyDisplay` override table against the 8796 method
   set above (slot 184/188/212/246/178/177/241/330/333/287/271/285), not
   against the 24A446 names (`validateSwap`, `kickSwapQueue`,
   `collectCompletionReports`, `applyStateRequest`, `cancelSwapsAfterTimeout`
   are not 8796 symbols).
3. Compare IOHIDDevice 207 slots with 24A446 before touching the HID recipe.
4. First boot validation must still check the bindings/checks in the fixture
   against the live kernel.
