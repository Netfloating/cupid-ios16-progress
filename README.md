# cupid-ios16-progress — 小米 12 移植 iPhone X / iOS 16.5（20F66）适配进度

最后更新：2026-12-17

本仓库汇总 **Xiaomi 12（`cupid`，Qualcomm SM8450 / WAIPIO）** 运行 **iPhone X（D22AP / iPhone10,3）
iOS 16.5（20F66，XNU 8796.101.5，kernelcache 8796）** 的适配进度：

- 真机启动链里程碑与当前阻塞
- OSMetaClass 元数据解码工具与全镜像数据库
- `IOMobileFramebufferLegacy` 8796 display ABI 研究结果
- 本地 UniXNU 修复补丁与 20F66 OS profile
- 全部真机测试启动镜像（见 Releases）

> 仅做研究/学习用途。真机测试一律 `fastboot boot`（内存启动，不写分区）；
> 不要在没有备份的情况下刷写 `userdata`。

## 1. 目标与真机

| 项目 | 值 |
| --- | --- |
| 设备 | Xiaomi 12 `cupid`，SM8450 (WAIPIO rev 2.2)，Bootloader 已解锁，slot a |
| 目标系统 | iPhone X (D22AP / iPhone10,3) iOS 16.5 (20F66) |
| 内核 | XNU 8796.101.5，kernelcache 49 MB，sha256 `e6fa7559…cfdad5` |
| 真机身份 | serial `e5b4f910`，cpuid `0x00000432e6673802`（platform seed 直接用它） |
| 面板 | 1080x2400，GOP / cont-splash 帧缓冲 `0xB8000000` |
| 显示/输入/GPU 状态 | 仅 UEFI GOP 帧缓冲；display/input/gpu/network/audio/power 驱动未实现 |

## 2. 仓库地图

| 仓库 | 内容 |
| --- | --- |
| [Netfloating/UniXNU-cupid-ios16](https://github.com/Netfloating/UniXNU-cupid-ios16) | 板级仓库：`board.toml`、`patches/xnu-8796/`（70+ XNU 补丁，含 cupid UFS/stack/diag 补丁）、`drivers/ShengUfs/`、`scripts/`、`docs/`、`notes/` |
| [Netfloating/UniXNU-cupid](https://github.com/Netfloating/UniXNU-cupid) | 设备仓库：`dts/cupid.dts`、iOS 27 时期研究与 `docs/research/`（含 `DISPLAY-ABI-8796-20F66.md`）、`scripts/legacy-display-cupid-8796.json` |
| **Netfloating/cupid-ios16-progress**（本仓库） | 进度总览、分析工具与数据、UniXNU 本地补丁、20F66 profile、启动镜像索引 |
| 上游依赖 | [UniXNU/UniXNU](https://github.com/UniXNU/UniXNU)、`uefi-sheng` / `obaosp/uefi-cupid`、`xnu-8796.101.5` 源码 |

## 3. 当前进度（2026-12-17）

### 3.1 启动链：已真机跑到内核接管与 UFS root check

从 `fastboot boot` 版本 v7 到 v28，逐项根因与修复（全部真机验证）：

| 版本 | 修复/结论 |
| --- | --- |
| v5 | ABL 的 ramoops `0xA7000000+0x400000` 覆盖整个 UEFI FD，FD 被写坏；FD_BASE 搬到 `0xA7400000`，SEC 通过、进入 BDS |
| v6 | `ENABLE_SECUREBOOT=1` 导致未签名的 `UniXNU.efi` 被拒（No Operating System Found）；改为 `0` 后 UniXNU 菜单出现 |
| v7 | ABL 在 boot ramdisk 前加了 vendor ramdisk 前缀，`UNXNFAT1` 不在 offset 0；`UniXNURamDiskDxe` 增加 256 MiB 扫描定位 |
| v8 | `PublishInitrd()` 末尾把 `mRamBase` 重置回 initrd 起始，chunk 表错位；删除后菜单显示 `unixnu.toml` 与 `iOS 16.5 / iPhone X on Xiaomi 12` 启动项 |
| v9 | trustcache 不能直接用 IPSW 的 IM4P 文件；从两个 IM4P 提取 version-2 module 重打包为合法 bundle（count+offsets+modules，67740 B），越过 Compromised Data，`UNIXBOOT: hand-off to the kernel` |
| v11 | entry probe 三色块 + 6 秒 PSCI reset 证明 **MMU 已成功开启**；此前“卡住”是三色块停在品红阶段的误判 |
| v13–v15b | 在 `_arm_init` 各调用点后插 reset 探针做二分：`_arm_set_kernel_tbi` 后能重启，`_arm_vm_init` / `_machine_startup` 后不能 → 卡在 `_arm_init` 的 call 2–30 区间 |
| v28 | UFS probe 内核跑完整个早期启动（越过 `arm_init` CPU 拓扑卡点），进入 `NATIVE_UFS root check`：`userdata first=3060000 last=3aad7fa`、`blk0 magic 6cf07a54 … ext4magic=5bd8 ext4blocks=133`、`manifest status=1 windows=0 @NativeUfs.cpp:2893` |

**当前唯一阻塞**：`userdata` 分区仍是安卓 ext4，没有 iOS 根文件系统的 `SHNGROOT` manifest。
继续推进需要 `fastboot flash userdata userdata-root.img`（7.78 GiB，sha256
`818e4e37…2631`，已构建并 OVERALL PASS 校验）——**会永久清空安卓数据**，因此暂停，未执行。
设备当前不在 fastboot，未写任何分区。

### 3.2 kernel / ABI 分析

**OSMetaClass 元数据（iOS 16 prelink kernelcache）**

- 编码规则：`__mod_init_func` 是函数指针数组（一项可构造多个类），`gMetaClass` 是每类独立的
  全局对象（`0x28` 字节，位于可写 `__DATA`，文件内为 0 由构造器填充）；构造现场为
  `adrp/add x0,&gMetaClass; x1=className; x2=super::gMetaClass; w3=sizeof; bl OSMetaClass::OSMetaClass`
  后 `str &MetaClass_vtable,[x0]`。
- 实例 vtable 定位：**slot 7 固定为 `getMetaClass()`**（`adrp x0; add x0,#off; ret`，
  `base = site - 7*8`）；MetaClass vtable **slot 13 = `alloc()`**
  （`movz/movk w1,#size; bl new` → concrete；`mov x0,#0; ret` → abstract）。
- 全镜像结果：**2347 类**，0 冲突；2329 个有实例 vtable 的类 slot7 100% 校验通过；
  18 类无实例 vtable（17 个在 `AGXG10P` + `AppleBCMWLANRxByteRing`，全部 abstract）；
  `alloc`：**concrete 2018 / abstract 329 / 未识别 0**；
  继承边 1275 条内部 + 1072 条指向 39 个已符号化内核类（OSObject 417 / IOService 351 / IOUserClient 134）。
- 输出：`tools/OSMetaClass-classes.xlsx`（2347 行 + NoVtable / AGXG10P-NoVtable /
  AGXG10P-All / Smallest-3 / Summary 分页）、`tools/OSMetaClass-db.json`、
  `docs/OSMetaClass-format.txt`、`docs/OSMetaClass-scan.txt`。

**Display 8796 ABI（`IOMobileFramebufferLegacy`）**

- 8796 Legacy vtable = **338 槽**（174 own + 155 内核/他 kext + 9 pure：
  `211,212,242,243,292,293,321,322,329`），实例大小 `0x1660`，
  vtable `0xfffffff006def260`，`gMetaClass` `0xfffffff007a40540`，
  构造/析构 `0xfffffff005c0dbbc` / `0xfffffff005c0db88`，`alloc` = abstract。
- **结论：24A446 / 21H461 的槽号不能套到 8796**。pure 锚点显示 8796→21H461 分段漂移
  （+0/+1/+3/+14/+16）；实证：21H461 的 `startHardware=288` 在 8796 槽 285 实际是
  `create_default_fb_surface`。8796 也没有 `validateSwap` / `kickSwapQueue` /
  `collectCompletionReports` / `applyStateRequest` / `cancelSwapsAfterTimeout` 这些方法名；
  它自己的 swap 方法集是 `swap_submit`(178)、`isLayerValidForSwap`(177)、
  `swap_wait_gated`(241)、`clear_up_swap_queue_gated`(330)、`surface_complete`(333)。
- 已确认方法：`init`(21)、`setProperties`(44)、`start`(86)、`stop`(87)、
  `newUserClient`(141)、`getDotPitch`(188)、`isMainDisplay`(184)、
  `getDisplayDimensions`(246，写 `this+0x1458/0x145c`)、`create_default_fb_surface`(285)、
  `setDisplayRefreshProperties`(287)、`reprogramDisplayWithDummySwapAPT_gated`(301)、
  `clear_up_swap_queue_gated`(330)、`surface_complete`(333) 等，详见
  `docs/DISPLAY-ABI-8796-20F66.md` 与 `docs/IOMobileFramebufferLegacy-8796-vtable.txt`。
- 字段：width `0x1458` / height `0x145c`（确认）；`vsync_clients` `0x1320`、
  `surface_root` `0x13a8`、`default_surface` `0x13c0`（probable）。

**尚未完成**

- swap queue `current/head/tail` 字段偏移（24A446 的相对偏移不适用）
- `IOHIDDevice` 207 槽逐槽比对；`NativeLegacyDisplay` 按 8796 方法集重写
- display/input/gpu/network/audio/power 驱动整体仍属 planned
- 6 个 `alloc` 未识别类已经清零（movz+movk 32 位大尺寸），无遗留

## 4. 目录说明

```
docs/        进度与研究报告、OSMetaClass 文本、8796 vtable 清单
tools/       可重跑的分析/导出工具与数据
unixnu-local/  UniXNU 本地修复补丁、20F66 OS profile、DTB
images/      启动镜像索引（实际镜像在 Releases 附件，SHA256SUMS 见内）
```

- `unixnu-local/patches/0001-unixnu-bootimg-reuse-existing-dtb-node.patch`：
  `bootimg.patch_dtb()` 在 `fdtput -c` 报 `FDT_ERR_EXISTS` 时复用已有节点（含回归测试）。
- `unixnu-local/patches/0002-armcpu-weak-sleep-hook.patch`：`arm64_platform_sleep_hook`
  改为 weak 定义，保证最小内核可链接。
- `unixnu-local/profiles/os/ios-16.5-20F66/`：20F66 OS profile（含 `abi/original-classes.json`）。
- `unixnu-local/dtb/cupid-live-cleaned.dtb`：由用户提供的真机 FDT 清洗而来（删掉
  `/chosen/*` 安卓状态、memory 归一 `0x80000000+0x80000000`、加 `/psci`、cluster 类型），
  是 v28 及之后使用的默认 DTB（sha256 `775e968a…9445`）。

## 5. 工具（`tools/`）

| 文件 | 用途 |
| --- | --- |
| `prelink_decode.py` | iOS 16 prelink kernelcache 解码器：kext 布局、stub、vtable、OSMetaClass 扫描与绑定（子命令 `list/vtables/class/reloc/methods/bind/meta/metascan`） |
| `arm64mini.py` | 轻量 ARM64 指令解码/跟踪辅助（被 `prelink_decode.py` 复用） |
| `export_classes_xlsx.py` | 从 `OSMetaClass-db.json` + kernelcache 生成 `OSMetaClass-classes.xlsx`（含 6 个分页） |
| `export_display_abi.py` | 生成 8796 display ABI 报告/JSON/fixture/profile/vtable 清单 |
| `OSMetaClass-db.json` | 全镜像 2347 类元数据（1.2 MB） |
| `OSMetaClass-classes.xlsx` | 按 `classSize` 排序的类表 + NoVtable / AGXG10P 等分页 |
| `display-8796-abi.json` | 8796 display ABI 机读版（slot_table/methods/fields/bindings） |

依赖：Python 3、`llvm-mc`/`llvm-objdump`（反汇编）、`c++filt`、`openpyxl`，以及本地
iOS 16.5 20F66 `kernelcache.decompressed`（不随仓库分发，路径由脚本常量指定）。

## 6. 启动镜像（Releases）

仓库不直接存 30 MB 级二进制；全部 21 个真机测试镜像（v7 … v28，共 483 MB）放在
GitHub Release 附件里：
<https://github.com/Netfloating/cupid-ios16-progress/releases/tag/boot-images-2026-12-10>，
文件名与 SHA256 见 `images/SHA256SUMS` 与 `images/README.md`。
其中最新且已验证最远的是
`cupid-ios16-boot-v28-ufsprobe.img`（30,056,448 B，
sha256 `5abaa47330d44b3724bc0c0cadebc87d1a9c5d9044d9e2e3130b08461400dd30`）。

## 7. 构建环境要点

- 内核构建需要**定制 LLVM**（`__builtin_xnu_type_*` builtin 补丁，无 fallback），系统 clang-18 不可替代。
- 本机网络：`github.com` 需走系统代理（`127.0.0.1:7897`，git 需
  `-c http.sslBackend=openssl`），`api.github.com` 可直连。
- 真机测试全程只用 `fastboot boot`，未 flash/erase；`userdata` 刷写是破坏性操作，需三思。
