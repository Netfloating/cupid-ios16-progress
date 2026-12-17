# unixnu-local — UniXNU 本地改动快照

这些改动不在任何已发布的 UniXNU 仓库里，是 cupid/iOS 16.5 适配期间在本地
`UniXNU` 工作树上做的修复，单独保存为补丁/文件以免丢失。

## patches/

- `0001-unixnu-bootimg-reuse-existing-dtb-node.patch`
  `scripts/unixnu/bootimg.py`：`patch_dtb()` 在 `fdtput -c` 报 `FDT_ERR_EXISTS`
  （真机 FDT 已含 board 节点）时复用已有节点；`scripts/unixnu/test_boot_template.py`
  增加对应回归测试。
- `0002-armcpu-weak-sleep-hook.patch`
  `drivers/ArmCpu/ArmCpu.cpp`：`arm64_platform_sleep_hook` 从 `weak_import` 改为
  weak 定义并初始化为 `nullptr`，让最小内核在没有平台 hook 时也能链接。

打在 UniXNU（`git checkout` 对应版本后）：

```bash
git -C ../UniXNU apply ../cupid-ios16-progress/unixnu-local/patches/0001-unixnu-bootimg-reuse-existing-dtb-node.patch
git -C ../UniXNU/drivers/ArmCpu apply ../cupid-ios16-progress/unixnu-local/patches/0002-armcpu-weak-sleep-hook.patch
```

## profiles/os/ios-16.5-20F66/

20F66 OS profile 的当前版本（`profile.toml`、`configs/ios.config`、`patch-rebase.md`、
`patches/xnu/series`，以及包含 4 个类记录的 `abi/original-classes.json`）。

## dtb/

- `cupid-live-cleaned.dtb`（878,780 B，sha256 `775e968a…9445`）：由用户提供的真机 FDT
  清洗得到：删除 `/chosen/{linux,initrd-start,initrd-end,kaslr-seed,bootargs}`，
  memory 归一为 `0x80000000+0x80000000`，新增 `/psci` method=smc，cpu0-3 cluster-type=E、
  cpu4-7=P。自 2026-12-08 起是 `UniXNU-cupid-ios16/board.toml` 的默认 DTB。
- `cupid.dtb`（451,042 B）：早期由 LineageOS DTS 编译的开源 DTB（`/memory` 为占位 0，
  仅留作对照/回退）。
