# tools — 分析/导出工具与数据

本目录是 2026-12-16/17 在小米 12 移植过程中使用的分析工具快照。脚本里保留了当时的
开发机路径（WSL 侧 `/mnt/c/Users/Admin/WorkBuddy/2026-12-04-13-54-03`、
`/opt/hackios-native/tools/…`），换机器运行前请改 `ROOT` / `DB` 常量。

## 依赖

- Python 3.10+
- `llvm-mc`、`llvm-objdump`（反汇编 `-mattr=+v8a`，用于 `prelink_decode.py`）
- `c++filt`（解内核 `gMetaClass` 符号）
- `openpyxl`（仅 `export_classes_xlsx.py`）
- 本地 iOS 16.5 20F66 `kernelcache.decompressed`（`prelink_decode.DEFAULT_KC`；
  不随仓库分发，SHA256 应与 profile pin 一致 `e6fa7559…cfdad5`）

## prelink_decode.py

iOS 16 classic-prelink kernelcache 解码器：kext 布局、stub、vtable、OSMetaClass。

```bash
python3 prelink_decode.py list [--filter STR]
python3 prelink_decode.py vtables <bundle-id> [--min N] [--describe]
python3 prelink_decode.py class <ClassName> [--describe]
python3 prelink_decode.py reloc --va 0xADDR
python3 prelink_decode.py bind <ClassName> [--list-methods]
python3 prelink_decode.py meta <bundle-id> [--sigs] [--json] [--all]
python3 prelink_decode.py metascan [--json] [bundle-id ...]
```

要点（详见脚本头部 docstring 与 `../docs/OSMetaClass-format.txt`）：

- `gMetaClass` 是每类独立的 0x28 字节对象，位于 kext 可写 `__DATA`（`__common/__bss`），
  文件内为 0，运行时由 `__mod_init_func` 构造器填充。
- 实例 vtable：slot 7 是 `getMetaClass()`（`adrp x0,&gMetaClass; add x0,#off; ret`），
  `base = site − 7×8`。
- MetaClass vtable：14 槽，slot 13 = `alloc()`（concrete：`movz/movk w1,#size; bl new`；
  abstract：`mov x0,#0; ret`）。
- 20F66 结果：2347 类、2329 个实例 vtable slot7 全部校验通过、
  18 个无实例 vtable（全 abstract）、alloc 未识别 0。

## export_classes_xlsx.py

读取 `OSMetaClass-db.json` + kernelcache，生成 `OSMetaClass-classes.xlsx`：
`Classes`（2347 行，按 classSize 降序）、`NoVtable`、`AGXG10P-NoVtable`、
`AGXG10P-All`、`Smallest-3`、`Summary`，每页带 Excel Table、自动筛选、冻结窗格。
脚本也会对缺 `alloc` 的记录用 MetaClass vtable slot 13 回填。

## export_display_abi.py

从 `OSMetaClass-db.json` + kernelcache 生成 8796 `IOMobileFramebufferLegacy` 的
display ABI（338 槽）：
`display-8796-abi.json`、`IOMobileFramebufferLegacy-8796-vtable.txt`、
`legacy-display-cupid-8796.json`、`ios-16.5-20F66/abi/original-classes.json`。
方法名只在有直接证据（字符串、函数形态、pure 锚点、跨版本锚点）时才写入。

## 数据

| 文件 | 说明 |
| --- | --- |
| `OSMetaClass-db.json` | 全镜像 2347 类元数据（1.2 MB，`metascan --json` 输出） |
| `OSMetaClass-classes.xlsx` | 类表，见上 |
| `display-8796-abi.json` | 8796 display ABI 机读版（slot_table / methods / fields / bindings） |
| `arm64mini.py` | 轻量 ARM64 解码/跟踪辅助，被 `prelink_decode.py` 复用 |
