# 启动镜像（Releases 附件）

全部 21 个真机测试镜像（v7 … v28，共 483 MB）不放在 git 历史中，而是作为本仓库 GitHub Release
<https://github.com/Netfloating/cupid-ios16-progress/releases/tag/boot-images-2026-12-10>
的附件上传。

文件与 `SHA256SUMS` 逐字节一致。除 v9/v11/v28 外均为中间诊断版本；所有镜像都只用于 `fastboot boot` 内存启动。

| 文件 | 大小 (bytes) | SHA256 | 说明 |
| --- | ---: | --- | --- |
| `cupid-ios16-boot-v11.img` | 20,725,760 | `ccb1f3bf4cfd8a56b9ae7670ae51fe2660512ea5d1c0a3940a347fb02da4d9aa` | entry probe with --reset-delay 6 -> MMU on confirmed (auto reset after 6s) |
| `cupid-ios16-boot-v12.img` | 30,179,328 | `b1f565b4a871de98c5954da7396dd462aa8421caab4d2b067682f91d48289c0e` | no serial=3 + panic-screen kernel; still only 3 colour blocks |
| `cupid-ios16-boot-v13.img` | 30,728,192 | `334900fffb070a643b65f554098829e32f820d6dd65fea2902c857de943ad818` | reset after _machine_startup (call 58) -> no reset |
| `cupid-ios16-boot-v14.img` | 30,724,096 | `130c106496e969f65e64a1abd4f9333886013cfdda3deacadd53d17f3dffcd0e` | reset after _arm_vm_init (call 31) -> no reset |
| `cupid-ios16-boot-v15b.img` | 30,724,096 | `d644b25794fba14e3d755552cc7fccf8e3325453ce5c12bf2bdae75c846526d3` | reset after _arm_set_kernel_tbi (call 1) -> reset (stuck in arm_init call 2-30) |
| `cupid-ios16-boot-v16.img` | 30,728,192 | `60bf008f70bd1e09e247339b5481f7f44ee7bac4588a75eeee2aa34330a3b301` | reset after _platform_stall_panic_or_spin (call 14) |
| `cupid-ios16-boot-v17.img` | 30,724,096 | `4e9bf91cd88d17aa290093835037de347623c995a5525a19830ae7f2eb77ea10` | intermediate diagnostic build |
| `cupid-ios16-boot-v18.img` | 30,720,000 | `4b976b711464567de2383eca9877ab73a0d681d0a67fa5c9c3dab8d60a3dd2fc` | intermediate diagnostic build |
| `cupid-ios16-boot-v19.img` | 30,715,904 | `9ce258eac41e16d7e7e6a1c3010e789d467243ba44f754a09e1a49531387bdcf` | intermediate diagnostic build |
| `cupid-ios16-boot-v20.img` | 30,720,000 | `5af49f14c741e873e0312587b2bf02839d494df5a636e969f066cacaef6534ec` | intermediate diagnostic build |
| `cupid-ios16-boot-v21.img` | 30,720,000 | `9d653dfa011593b59f7b6fa1dc6fdda4a641349cfbbce711c565dcd878ef549d` | intermediate diagnostic build |
| `cupid-ios16-boot-v22.img` | 30,715,904 | `d45adf002f8f98d59ed4e5a3d12f530526d0541592abe3a526622322566cc365` | intermediate diagnostic build |
| `cupid-ios16-boot-v23-fixed.img` | 11,157,504 | `3c3ee3eb10b47797d9be7c1c7e8c011c468f40ace5d5c91120dd13013df2e2e1` | intermediate diagnostic build |
| `cupid-ios16-boot-v24-bnch.img` | 11,157,504 | `b379b945334d7be715f221c6f36f9fba6be3e3edd79bc9aaf2589c9b86b6414f` | intermediate diagnostic build |
| `cupid-ios16-boot-v25-slide.img` | 11,157,504 | `199e84345744aa43de6172d4b1615a97c7b764b2b3ee23668fd59e7ed9c9ace8` | intermediate diagnostic build |
| `cupid-ios16-boot-v26-aes.img` | 20,602,880 | `13ee83835f2dc206293e8956984b6ab83277f181f6d667ac6a9d57d3bbf3f616` | intermediate diagnostic build |
| `cupid-ios16-boot-v27-panic.img` | 30,056,448 | `0fe74197f17d11a9a90f9c0fde039020f45126267cf39278b510b7c091c6660c` | intermediate diagnostic build |
| `cupid-ios16-boot-v28-ufsprobe.img` | 30,056,448 | `5abaa47330d44b3724bc0c0cadebc87d1a9c5d9044d9e2e3130b08461400dd30` | UFS probe kernel: passes early boot, reaches NATIVE_UFS root check (manifest missing) |
| `cupid-ios16-boot-v7.img` | 11,210,752 | `20a9b02543214635130b4ed8e822af1cb5a302936435e75247bada6179dba290` | ramdisk ABL prefix scan; still "no boot entry found" |
| `cupid-ios16-boot-v8.img` | 11,210,752 | `3222ca460e89e37779ef1ef196082b393cd89691dece2e4cb915286a9bcb6059` | mRamBase reset fix -> menu shows unixnu.toml + boot entry; selecting gives Compromised Data |
| `cupid-ios16-boot-v9.img` | 11,272,192 | `50eff155aeed6c184ea1ac2d8e0d06ecf33cd86d98658541c1b33114b06c399f` | valid version-2 trustcache bundle -> DarwinBoot handoff / kernel entry reached |

## 说明

- `fastboot boot <img>` 只把镜像载入内存，不修改任何分区。
- v28 是已验证跑得最远的版本（2026-12-10）；后续若构建新镜像请在此表追加。
- v1–v6 镜像未保留在本地工作区；其结论见 `docs/BOOT-CHAIN-PROGRESS.md`。
