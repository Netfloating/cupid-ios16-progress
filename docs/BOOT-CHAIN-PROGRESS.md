# 启动链适配进度（小米 12 cupid → iPhone X iOS 16.5 20F66）

本文件按时间顺序记录真机启动链的根因与修复。所有测试均为 `fastboot boot`（内存启动），
未写过任何分区；安卓系统与数据保持完好。

## 里程碑总览

```
ABL (XBL) → UEFI (EDK2 FD, BootShim 解压) → UniXNU.efi (BDS) → UniXNU 菜单
  → DarwinBoot → XNU kernel (arm64e, 4 KiB pages) → arm_init → bsd_init → IOFindBSDRoot
  → NATIVE_UFS root check  ← 当前卡点（userdata 无 iOS manifest）
```

| 阶段 | 版本 | 结论 |
| --- | --- | --- |
| SEC / 解压 | v1–v5 | v5 定位并修复 ramoops 覆盖 FD（FD_BASE 搬到 `0xA7400000`），SEC/PEI/DXE 跑通进 BDS |
| BDS 找 OS | v6 | 关闭 `ENABLE_SECUREBOOT` 后未签名 UniXNU.efi 可运行，菜单出现 |
| ramdisk 挂载 | v7–v8 | 扫描 ABL 前缀找到 `UNXNFAT1`；修 `mRamBase` 重置，菜单读到 `unixnu.toml` 与启动项 |
| trustcache | v9 | 由 IM4P 重打包合法 version-2 bundle，越过 `Compromised Data`，DarwinBoot handoff 成功 |
| 内核入口 / MMU | v11 | 三色探针 + 6s PSCI reset 证明进入内核且 **MMU 开启成功** |
| arm_init 定位 | v13–v16 | 调用点 reset 二分：卡在 `_arm_init` call 2–30（`_arm_set_kernel_tbi` 之后、`_arm_vm_init` 之前） |
| 早期启动跑通 | v28 | 越过 arm_init，进入 `IOFindBSDRoot` / `NATIVE_UFS root check`，等 userdata manifest |
| 根文件系统 | 待做 | 需 `fastboot flash userdata userdata-root.img`（破坏性，未执行） |

## 详细记录

### v4 → v5：ramoops 覆盖 UEFI FD

- v4 真机报 `failed to decompress FV`；校验发现 FD 入口 SUM32 与预期不符，且 `PRE-DECOMP`
  阶段还在变化，说明有持续写入者。
- 原始 FDT `/reserved-memory` 中 `ramoops@0xa7000000 = 0xA7000000 + 0x400000`，正好覆盖整块
  FD（`0xA7000000..0xA72A2000`），XBL 的 pstore 启动期在写它。
- v5：ABL 加载点（arm64 Image `text_offset`）保持 `0xA7000000`，BootShim 搬运目标
  `FD_BASE` 改为干净 DRAM `0xA7400000`；UEFI 窗口 11 个区域整体 +4 MiB，
  Kernel 窗口 `0xA8400000+0x0FC00000` 仍止于 `0xB8000000`。
- 真机：不再报解压失败，进入 BDS（`failed to find an operating system`）。

### v6：Secure Boot 拦住未签名 app

- BDS 报 No Operating System Found。`UniXNU.efi` 的 PE security directory size = 0（未签名），
  而 `board.toml` 的 `ENABLE_SECUREBOOT=1` 会让 `SetupSecureBoot()` 启用 SB → 被拒。
- v6：`ENABLE_SECUREBOOT=0`（Null 加密库 / SB KeyStoreNull 分支）。
- 真机：SEC 全部通过，`UNIUNURAMDISK` 879,728 B 挂载成功，UniXNU 菜单（0.1.0）出现，
  但红字 `no boot entry found`（FAT 卷未挂载）。

### v7 → v8：ABL prefix 与 mRamBase

- 屏幕 `UNIUNURAMDISK: initrd block device size 0x191DCD8` 比 boot.img ramdisk 多
  15.875 MiB = ABL 在 boot ramdisk 前加了 vendor ramdisk prefix；驱动原来只在 offset 0 查
  `UNXNFAT1` 魔数。
- v7：`UniXNURamDiskDxe.c` 新增 `FindUnxnfatHeader()` 扫描 initrd 前 256 MiB 找魔数并平移基址。
- v7 仍 `no boot entry found`：`PublishInitrd()` 末尾又把 `mRamBase` 重置回原始地址，
  `RamBlockRead()` 用错位 chunk 表读数据 → `EFI_COMPROMISED_DATA`。
- v8：删掉那次重置。真机：菜单显示 `config: \EFI\UniXNU\unixnu.toml` 与启动项
  `iOS 16.5 / iPhone X on Xiaomi 12`；选中后返回 `Compromised Data`。

### v9：trustcache bundle

- `DarwinBoot.c` 的 `ValidTrustCaches()` 校验 `kernel.macho.trustcache` 失败：IPSW 原文件是
  **IM4P** 容器（`0x02018330` + `IM4P` + `trst`，首 4 字节被当 count=33676048 → 拒）。
- 合法格式：`count(u32)` + `offsets(u32[])` + 若干 version=2 module
  （`<I16sI`：ver=2 / uuid16 / entries，跟 N×24B entry：20B CDHash + 4B tag，hash 升序）。
- v9：从两个 IM4P（偏移 25 / 23）提取内含 version-2 module（2759 + 61 entries），重打包
  bundle 67,740 B（sha `d29198a3…bd5c`），Python 复刻校验通过；`mcopy` 替换 payload.img。
- 真机：越过 `Compromised Data`，打印 `UNIXBOOT: hand-off to the kernel`
  （kernel va `0xFFFFFFF003D0000` / pa `0x8401D0000`，entry pa `0x8437F9488`，
  args pa `0x844638000`，video `0xB8000000` 1080x2400）。
  `ExitBootServicesCallback: Failed to Locate SCM Protocol` 无害。

### v11：MMU 确认

- 三色块定义：绿 = DarwinBoot handoff，蓝 = stage1 内核入口(MMU off)，品红 = stage2
  MMU 开启前；此前三块都在却“卡住”，怀疑 MMU 失败。
- v11 用 `patch-xnu-entry-probe.py --reset-delay 6` 在 MMU 之后插 6 秒 PSCI reset：
  真机三色块 + 自动重启 ⇒ **MMU 开启成功**，内核在正常执行后续代码。

### v13 → v16：arm_init 卡点二分

- `_arm_init` @ `0xFFFFFFF0079BB1A0` 共 66 个调用（1=`_arm_set_kernel_tbi`，
  14=`_platform_stall_panic_or_spin`，31=`_arm_vm_init`，58=`_machine_startup`）。
- 在各调用点后插 6 秒 reset：
  - v13（after `_machine_startup` call 58）：不重启
  - v14（after `_arm_vm_init` call 31）：不重启
  - v15b（after `_arm_set_kernel_tbi` call 1）：重启
  ⇒ 卡点在 call 2–30 之间（与 CPU topology / SecureDT 早期初始化相关）。

### v28：内核跑通早期启动，进入 UFS root check

- v28-ufsprobe 内核相对干净内核仅 5 处字节差异：`0x3f5500` 注入 2798 B UFS probe 代码，
  `0x3f5488/0x3f7350/0x26c104/0x9ac96c` 分支修改；`_arm_init` 66 个调用链未改。
- 真机屏幕输出：
  - `userdata first=3060000 last=3aad7fa`
  - `blk0 magic 6cf07a54 de28729d ext4magic=5bd8 ext4blocks=133`
  - `manifest status=1 windows=0 @NativeUfs.cpp:2893`
  - frames/pages/free 正常打印
- 结论：**早期启动全部跑通**；唯一阻塞是 userdata 还是安卓 ext4，没有 iOS 根文件系统
  `SHNGROOT` manifest。

### 下一个动作（未执行）

`fastboot flash userdata userdata-root.img`（7.78 GiB，sha256 `818e4e37…2631`，
已 OVERALL PASS 校验；OS 窗口 @0x100000、SystemOS 窗口 @0x14fa00000 含 APFS NXSB）。
**该操作会永久清除安卓 userdata 数据**，2026-12-10 决定暂停；设备当前仍在安卓系统。
