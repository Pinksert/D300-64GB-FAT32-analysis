# Nikon D700 v1.02 → D300 v1.11 的 64 GB CF 卡（FAT32）支持研究归档

> 整理日期：2026-12-19（2026-12-20 修订：v3 16 GiB 钳位、旧产物说明与跨机型样本边界更正；2026-12-21 并入模拟器子模块自然启动 64 GB FAT32 挂载、三段 Cave 活体命中与固件升级检测链结论）  
> 状态：**静态比对、`fr_emu`/`frbox` 仿真与 QEMU fr-softmmu 补测完成；第 9 节含 D300 v1.11 真机行为确认（仅原版固件现象，补丁未做真机刷写验证）。**  
> 本归档汇总了从 D700 固件比对、D300 漏洞定位、最小补丁设计、仿真/QEMU 验证到“零填充仅解决 `Func B` 误计、不刷固件仍须 `< 32 GiB`”的已核实结论；跨机型历史版本的证据边界见 §9.4 与 `D3_D3X_D300S_64GB_analysis.md` §5/§7。

---

## 1. 背景与根因结论（D700 v1.01 → v1.02）

Nikon 于 2010 年 1 月 6 日发布了 D700 v1.02；同日尼康也发布了 D3 v2.02、D3X v1.01、D300S v1.01 的 **64 GB CF 卡**支持更新（仅 **FAT32**，不支持 exFAT）。本仓库只取得了 D700 的 2010 年前后直接样本；D3/D3X/D300S 的 2010 年旧包未取得，跨机型“同一份源码、同一次 2010 更新”的证据边界见 §9.4。

### 1.1 D700 固件基本信息
| 文件 | 大小 | SHA-256 | MD5 | 版本字符串 |
|---|---:|---|---|---|
| `D7000101.bin` | `7,864,322` B (`0x780002`) | `5aef941ae4cc457cad6d6109e38ae3586a2dba950760932f00ad338692f21d9d` | `23c17e27d83e13252cb1cf6db1d85879` | `Ver.1.01A D700 2008/11/14 for mass production` |
| `D7000102.bin` | `7,864,322` B (`0x780002`) | `19c7e1dd01f7f1e60e8bdcc701cb9375da4b33c1c41e7924515a995ad0c0a045` | `30c5f4e0432e478c58a29f3b2f343cd9` | `Ver.1.02f D700 2009/12/25 for mass production` |

- 架构：大端 Fujitsu FR，未加密。
- 线性地址映射：`file_off = vaddr + 0x40002`（`0x160000` 处有 2 字节 `ff ff` 前缀）。
- 标准化比对确认：v1.01 与 v1.02 之间**仅有的 FAT 逻辑变更**是两处各 `+18 B` 的反向空闲簇扫描补丁：
  - `Func A`（FAT16）：`1.01 @ 0x1F3616` → `1.02 @ 0x1F56C0`（`vaddr 0x1B56BE`）
  - `Func B`（FAT32）：`1.01 @ 0x1F3E4E` → `1.02 @ 0x1F5F0A`
- 格式化簇大小表（`1.01 @ 0x243D2E`、`1.02 @ 0x244092`）与 FAT32 坏簇标记（`0x0FFFFFF7`）均未改动。

### 1.2 漏洞机制
`g_volumes[]` 结构体（步长 `0x60` B；D700 `1.01 = 0x9F048B28`、`1.02 = 0x9F048E50`；D300 `1.11 = 0x9F5AF21C`）相关字段：

| 偏移 | 类型 | 含义 |
|---|---|---|
| `+0x31` | `uint8_t` | `sectors_per_cluster` (`spc`) |
| `+0x32` | `uint8_t` | `BPB_NumFATs` |
| `+0x33` | `uint8_t` | FS 类型（`1`=FAT12，`2`=FAT16，`3`=FAT32） |
| `+0x34` | `uint16_t` | `bytes_per_sector` |
| `+0x36` | `uint16_t` | `entries_per_sector` (`eps`: FAT16=`256`, FAT32=`128`) |
| `+0x40` | `uint32_t` | `fat_sectors` (`BPB_FATSz16/32`) |
| `+0x44` | `uint32_t` | `total_sectors` (`BPB_TotSec32`) |
| `+0x48` | `uint32_t` | `fat_start_sector` (`BPB_RsvdSecCnt`) |
| `+0x4C` | `uint32_t` | `data_start_sector` |
| `+0x58` | `uint32_t` | `total_fat_entries` (`total_clusters + 1`) |

- **原版错误逻辑**：
  - `n_secs = vol->fat_sectors (+0x40)`（含对齐填充）
  - `rem_ents = vol->total_fat_entries (+0x58) % (eps * 32)`（按真实有效表项算）
  - 当格式化工具将 `BPB_FATSz32` 向上对齐放大后，真实 FAT 末尾之外会多出全零填充扇区；反向扫描起始 LBA 与 `rem_ents` 脱节，导致越界读取填充扇区并误将 `0x00000000` 统计为空闲簇。
- **修复逻辑**：
  - 改用 `__udiv32` 计算 `n_secs = (vol->total_fat_entries + (eps - 1)) / eps`，保留 `__umod32` 计算 `rem_ents`。

特征字节：
- **漏洞 36 字节特征**（D700 1.01 与 D300 1.11 完全一致）：
  `c4 8d 00 01 c4 0d 00 02 8b 18 a6 28 8b 89 ac 19 8b 91 b0 51 3f f1 c3 6d c1 f1 01 0b 82 19 b4 5b c5 8d 00 04`
- **D700 1.02 修复 16 字节特征**：
  `b7 50 a6 c0 3f 60 c3 6d 01 05 c5 8d 3f 75 00 04`

---

## 2. D300 v1.11（`B3000111.bin`）核查结果

### 2.1 容器与校验机制（无加密）
与 D300S / D600 等使用 `nikon_fw.py` XOR 加密容器（`T1`/`T2`/`T3`/`FIX`）的机型不同，**D300 v1.11 官方升级包解压后就是两个独立的明文 `.bin` 镜像**，无外层加密容器：

| 文件 | 大小 | 尾部 CRC-16/CCITT-FALSE | SHA-256 |
|---|---:|---|---|
| `A3000111.bin` | `0x80002` B | `0x4F36` | — |
| `B3000111.bin` | `0x700000` B | `0x9F23` | `21af31a47cb3b1d3137ed655da1c20cce9f6a1b53b4ee3a7f3ff2a4f0f91b574` |
| `B3000111_fat64.bin`（补丁版，运行 `patch_d300_fat64.py` 生成、未入库） | `0x700000` B | `0x3DA8` | `66443c554c33a897192e3558e1991673a8989a05e913093be19d1385ffd44c9f` |

- 校验算法：大端 CRC-16/CCITT-FALSE（多项式 `0x1021`，初值 `0x0000`，覆盖 `data[:-2]`，等价于 `binascii.crc_hqx(data[:-2], 0)`）。
- 线性地址映射：`vaddr = file_off + 0x40000`。

### 2.2 关键函数与地址
- `g_volumes[]`：`0x9F5AF21C`
- `__udiv32`：`0x001B66C4`（`foff 0x1766C4`，仅破坏 `r4`、`mdl`、`mdh` 和标志位）
- `__umod32`：`0x001B67A8`（`foff 0x1767A8`）
- `read_fat_sectors`：`0x001B2416`
- `Func A`（FAT16）：入口 `0x001B06FA`，hook `0x001B0712`（`foff 0x170712`），汇聚点 `0x001B0736`
- `Func B`（FAT32）：入口 `0x001B0F32`，hook `0x001B0F4A`（`foff 0x170F4A`），汇聚点 `0x001B0F6E`
- 调用链：挂载流程 `0x001B2C1E` → 分发器 `0x001B1570` → `Func A` / `Func B` / FAT12(`0x001AFD48`)；若返回值 `< 0`，`0x001B2C2A` 直接走挂载失败分支，否则写入 `vol+0x5C`。
- 纯 `0xFF` 代码洞：`foff 0x550000..0x551000`（`vaddr 0x00590000..0x00591000`）。

### 2.3 其他相关模块排查（均无 32 GiB 硬限制）
1. **FAT32 挂载参数初始化（`0x001B27E0..0x001B28DE`）**
   - `total_sectors (+0x44)` 按完整 32 位无符号解析（上限 2 TiB）。
   - `data_start_sector (+0x4C) = fat_start_sector + fat_sectors * num_fats`（32 位无符号，保留对齐填充是正确的）。
   - `total_fat_entries (+0x58) = (total_sectors - data_start_sector) / sectors_per_cluster + 1`（无符号 `__udiv32`）。
   - 阈值检查（`0x001B28CA..0x001B28D8`）：仅检查 `>= 0xFFF5`（不足返回 `0x80001006`），无上界截断。
2. **参数校验函数（`0x001B2EC0..0x001B2F4A`）**
   - 仅检查 `bytes_per_sector == sector_size`、各扇区偏移单调关系及 `sectors_per_cluster != 0`，无 32 GiB/64 GiB 限制。
3. **内置 FAT32 格式化簇大小表（`0x001E275C..0x001E278C`，与 D700 v1.02 逐字节一致）**
   - `0x00010428`（~32.5 MiB）→ `1` 扇区/簇（512 B）
   - `0x00082000`（260 MiB）→ `1` 扇区/簇（512 B）
   - `0x01000000`（8 GiB）→ `8` 扇区/簇（4 KB）
   - `0x02000000`（16 GiB）→ `16` 扇区/簇（8 KB）
   - `0x04000000`（32 GiB）→ `32` 扇区/簇（16 KB）
   - `0xFFFFFFFF`（> 32 GiB）→ **`64` 扇区/簇（32 KB）**
4. **每卷缓存池初始化（`0x001B28E8`）**
   - 每卷分配 `0x14200` B（80.5 KiB）：
     - FAT 扇区缓存 `0x9F5AEE08`：`0x20` 个 `0x200` B 节点（`0x4000` B）
     - 辅助单扇区缓存 `0x9F5AEDE8`（`+0x4000..+0x4200`）
     - 簇缓存池 `0x9F5AEAD8`（`+0x4200..+0x14200`，总长 **`0x10000` B = 64 KiB**）。64 GB FAT32 在 32 KB 簇下（`512 × 64 = 0x8000`）可正常分配 2 个完整簇缓存节点。
5. **容量常量 `LDI:32` 扫描（FAT 区 `0x001A8000..0x001B8000`）**
   - `0x04000000`（32 GiB）：**0 处**
   - `0x08000000`（64 GiB）：**0 处**
   - `0x0FFFFFFF`（全固件）：**0 处**
   - `0x03FFFFFF`（全固件）：**0 处**
   - `0x0FFFFFF7`（FAT32 坏簇标记）：**3 处**（`0x001B0D84`、`0x001B0E20`、`0x001B0EB4`）

---

## 3. FAT 扫描最小化补丁方案（Func A / Func B 两处，合计 188 字节；不含 §9 的 g_free_16b 钳位）

- `Func A`：`0x001B0712` 写入 `9f 8c 00 59 00 00 97 0c`（后接 14 个 `nop` `9f a0`）→ cave `0x00590000`（`58 B`）→ 汇聚点 `0x001B0736`。
- `Func B`：`0x001B0F4A` 写入 `9f 8c 00 59 00 40 97 0c`（后接 14 个 `nop` `9f a0`）→ cave `0x00590040`（`58 B`）→ 汇聚点 `0x001B0F6E`。
- 已验证两个 hook 区间内部均无 32 位字面量地址引用。

`Func B` Stub 反汇编（`fr_dis.py`）：
```text
00590040  c36d           ldi:8    #0x36, r13       ; eps offset
00590042  010b           lduh     r0, r11          ; r11 = eps
00590044  c58d           ldi:8    #0x58, r13       ; total_fat_entries offset
00590046  0004           ld       r0, r4           ; r4 = total_fat_entries
00590048  8b48           mov      r4, r8           ; save total_fat_entries
0059004A  a6b4           add      r11, r4
0059004C  a5f4           add2     #-1, r4
0059004E  9f8c001b66c4   ldi:32   #0x1B66C4, r12   ; __udiv32
00590054  9f1c           call:d   r12
00590056  8bb5           mov      r11, r5          ; divisor = eps
00590058  8b42           mov      r4, r2           ; r2 = n_secs
0059005A  8b84           mov      r8, r4           ; restore r4 = total_fat_entries
0059005C  c48d           ldi:8    #0x48, r13       ; fat_start_sector
0059005E  0001           ld       r0, r1
00590060  8b18           mov      r1, r8
00590062  a628           add      r2, r8           ; r8 = fat_start + n_secs
00590064  8b29           mov      r2, r9
00590066  8b21           mov      r2, r1
00590068  b051           lsr      #0x5, r1
0059006A  3ff1           st       #-4, r1          ; local[-4] = n_secs >> 5
0059006C  c1f1           ldi:8    #0x1F, r1
0059006E  8219           and      r1, r9           ; r9 = n_secs & 0x1F
00590070  b45b           lsl      #0x5, r11        ; r11 = eps << 5
00590072  9f8c001b0f6e   ldi:32   #0x1B0F6E, r12   ; rejoin before __umod32
00590078  970c           jmp      r12
```
仅施加本节两处 FAT 扫描补丁（不含 §9 的 g_free_16b 钳位）时重算 CRC-16：`0x9F23` → **`0xC464`**（该中间版本已废弃）；当前完整 v3 补丁产物 CRC-16 为 **`0x3DA8`**，见 §9.3。

---

## 4. 仿真验证结果（`D300-emulator-analysis`）

> 说明：本节 4.1–4.3 的矩阵基于仓库内置的 `emu/fr_dis.py`、`emu/fr_emu.py` 和 `frbox` 采集；`emu/frbox/` 无物理 CF/IDE 控制器模型。QEMU 侧子模块 `qemu-fr/hw/fr/d300_cf.c` 已合入 CF/IDE 控制器模型（v4，`D300_CF=1`）与自然启动 FAT32 挂载断言 `probe_natural_fat32.py`（64 项 PASS），但本节矩阵不依赖该模型；QEMU `fr-softmmu` 上已编译并补测的部分见 §9.5（子模块 `c444e9b` 另含 `docs/natural-boot-cf-trace.md`、`docs/b3000112-diff-audit.md`、`docs/cf-fw-update-chain.md`）。

### 4.1 `fr_emu.py` 单元测试矩阵
| 用例 | 原版 `r8` / `local[-4]` / `r9` | 补丁 `r8` / `local[-4]` / `r9` | 期望 `n_secs` | 结论 |
|---|---:|---:|---:|---|
| FAT16 正常（无填充） | `288` / `8` / `0` | `288` / `8` / `0` | `256` | 一致 |
| FAT16 带填充 | `292` / `8` / `4` | `286` / `7` / `30` | `254` | 已修复 |
| FAT32 16GB 正常 | `3939` / `122` / `3` | `3939` / `122` / `3` | `3907` | 一致 |
| FAT32 32GB 整除 | `7712` / `240` / `0` | `7712` / `240` / `0` | `7680` | 一致 |
| FAT32 64GB 对齐填充 | `18432` / `512` / `0` | `17307` / `476` / `27` | `15259` | 已修复 |
| FAT32 边界余数=1 | `16128` / `500` / `0` | `15129` / `468` / `25` | `15001` | 已修复 |

穿透原生 `__umod32` 至 `0x001B0F78`（64 GB 对齐填充，`total_fat_entries = 1,953,125`）：
- 原版：`r8 = 18432`，`r4 = 3429`，`local[-4] = 512`，`r9 = 0`
- 补丁：`r8 = 17307`，`r4 = 3429`（`1953125 % 4096`），`local[-4] = 476`，`r9 = 27`

### 4.2 `frbox` 启动黄金基准回归（`d300-b`）
从复位入口运行至 `0x000407D8`（`spin_guard=False`）：
- 原版 `B3000111.bin`：`191,519` 步，`halted=False`
- 补丁 `B3000111_fat64.bin`：`191,519` 步，`halted=False`
- 22 项快照字段（`R0–R15`、`PS`、`TBR/RP/SSP/USP/MDH/MDL` 等）：**0 项差异**。

### 4.3 64 GB CF 卡插入模拟（完整 `Func B`）
虚拟卷参数：`fat_start = 2048`，`eps = 128`，`total_fat_entries = 1,953,125`（真实 `n_secs = 15,259`），`BPB_FATSz32 = 16,384`（含 `1,125` 个全零填充扇区 `17307..18431`），有效簇中仅末尾 3 个簇（`1,953,122..1,953,124`）空闲；拦截 `read_fat_sectors`（`0x001B2416`）并初始化 `*(0x9F5AEE08 + 0x04 + 0x0C) = 0x9F600000`：

| 镜像 | 首次读取 `(lba, count)` | 统计空闲簇数 (`out_count`) | 下一批读取 |
|---|---|---|---|
| 原版 `B3000111.bin` | `(18400, 32)` | **`3430`（误扫全零填充区）** | `(18368, 32)` |
| 补丁版 `B3000111_fat64.bin` | **`(17280, 27)`** | **`3`（完全正确）** | `(17248, 32)` |

---

## 5. 不修改固件时的局部规避（仅 `Func B`）与容量上限

> **重要更正**：§9 真机实测已确认，**零填充只解决 `Func B` 的尾部假空闲簇误计，不能解决 `g_free_16b` 溢出导致的 `FULL`**。不刷固件时，必须**同时**满足以下两个条件：
> 1. **零填充**（避免 `Func B` 越界误计假空闲簇）；
> 2. **分区/可用空间严格 `< 32 GiB`**（原版 D300 v1.11 实测 `≤ 31 GB` 彻底消除 `FULL`；恰为 `32 GiB` 时 `0x80000000` 有符号已为负）。

### 5.1 零填充能解决什么
只要 FAT32 满足：
$$\text{BPB\_FATSz32} = \left\lceil \frac{\text{total\_clusters} + 1}{128} \right\rceil$$
即 **FAT 表末尾零填充**，原版 `Func B` 与补丁版 `Func B` 的计算结果等价。但对 `> 32 GiB` 分区，原版固件仍会在 `g_free_16b`（`0x9F5905CC`）处溢出判负，持续显示 `FULL`。

### 5.2 推荐格式化参数（标准兼容布局）
- 分区表：**MBR**，单主分区，类型 `0x0C`（FAT32 LBA），不要 GPT。
- 逻辑扇区大小：**512 B**。
- 分区大小：不刷固件时须 **`< 32 GiB`**（建议 `≤ 31 GB`）；刷入 v3 补丁后才可使用 64 GB 整分区。
- 簇大小：**32 KB**（`sectors_per_cluster = 64`），不要用 64 KB 簇。
- `BPB_NumFATs`：**2**。
- `BPB_FATSz32`：精确等于 `ceil((total_clusters + 1) / 128)`（零填充）。
- 跨设备兼容性：该布局完全符合 FAT32 标准，Windows / macOS / Linux / 手机读卡器 / 其他相机均可原生读写；仅受 FAT32 单文件 4 GB 上限约束，且后续避免在其他设备上重格。

### 5.3 配套脚本 `check_d300_fat32.py`
纯 Python 3 只读检测与零填充参数计算工具：
```bash
# 检测 CF 卡或镜像
python3 check_d300_fat32.py /dev/sdb
# 仅检测 512 字节 VBR/PBR
python3 check_d300_fat32.py --vbr-only pbr.bin
# 仅按分区总扇区数计算零填充参数
python3 check_d300_fat32.py --calc 125040640
```
（例如 `TotSec32 = 125040640`、`part_start = 2048` 时，推荐 `RsvdSecCnt = 70`、`BPB_FATSz32 = 15261`，按 64 扇区对齐且零填充。）

---

## 6. 真机风险与恢复手段

1. **保留原版备份**：准备小容量 FAT16/FAT32 CF 卡，放好官方原版 `B3000111.bin`（或 v1.10/v1.11 原包）。
2. **软隔离**：不修改 `A3000111.bin` 与 B 启动引导区；刷写时保证满电或稳定外接电源。
3. **硬恢复兜底**：若要做真机固件实验，优先使用测试机/二手拆机主板，或先用外部编程器完整 Dump 并双倍校验 B 固件 NOR Flash 芯片的原始 1:1 物理镜像，变砖后可直写复原。
4. **升级检测链与 CF 寄存器口径（模拟器子模块结论，非真机刷写）**：D300 根目录扫描 `B300????.BIN` / `A300????.BIN`（入口 `0x0017A60E`），`0x0017B52E` 对 B 段文件严格校验大小 `0x700000`、签名串 `D300FirmwareSignature`（`0x001C2C38`）与 9 字节版本串（`0x001C2C50`），该函数不做全文件 CRC；客户机内注入实测 9/9 PASS，v1.11 宿主可识别并接受 `B3000112.BIN`（读出 `Ver.1.12 `）。CF/IDE 控制器与 FR30 片上 DMAC 寄存器口径已在 QEMU 模型中静态/动态核对（子模块 `results/analysis/cf_model_integration.md`）。仍未经真机验证：菜单入口 `0x0021C1F6 → 0x0017A60E` 到实际 Flash 擦写/重启的完整刷机流程、硬件时序与主板 Flash 丝印型号。

---

## 7. 参考仓库与本会话产物

- 参考仓库：
  - `https://github.com/Pinksert/Nikon-DSLR-AF-P-Fujitsu-FR`
  - `https://github.com/simeonpilgrim/ghidra_fujitsu_fr`
  - `https://github.com/Pinksert/D300-firmware-analysis`
  - `https://github.com/Pinksert/D300-emulator-analysis`（本次并入结论对应 `docs/natural-boot-cf-trace.md`、`docs/b3000112-diff-audit.md`、`docs/cf-fw-update-chain.md`）
- 已生成文件：
  - `D700_firmware_bins.zip`（解压出的 `D7000101.bin` 与 `D7000102.bin`）
  - `D300_111_fat64_patch.zip`（旧版归档；当前 v3 的 `B3000111_fat64.bin` 请按 §8 运行 `patch_d300_fat64.py` 生成，不入库）
  - `check_d300_fat32.py`（只读检测与零填充计算脚本）
  - `d300_fat64_research_archive.md`（本归档文档）

---

## 8. 复现与子模块说明

本仓库已将 `D300-firmware-analysis` 与 `D300-emulator-analysis` 添加为 Git 子模块，拉取后可直接运行 `patch_d300_fat64.py`：

```bash
git clone --recurse-submodules https://github.com/Pinksert/D300-64GB-FAT32-analysis.git
cd D300-64GB-FAT32-analysis
python3 patch_d300_fat64.py
```

---

## 9. 重大补充：真机 `FULL` 根因与第 3 处修复（`g_free_16b` 溢出钳位）

真机实测确认：即便按 **MBR + FAT32 + 32 KB 簇 + 零填充 `BPB_FATSz32 = 15263`**（`padding = 0`）且在 D300 机内格式化后，64 GB 卡仍持续显示 **`FULL`**。

### 9.1 根因（D700 v1.01 → v1.02 官方改动对照 + D300 实机行为确认）
D300 v1.11 在 `0x00153C94..0x00153CA4` 将剩余空间按 **16 字节单位**（`cluster_bytes >> 4`）写入 `0x9F5905CC`：
- **D700 v1.01 / D300 v1.11**：`lsr #0x4, r0`（16 B 单位，有符号 `int32_t` 上限 **`32 GiB`**）。
  - 64 GB 实测卡（`1,953,536 × 32768 / 16`）= `0xEE780000` → 按有符号数看是 **`-294,125,568`**。
  - 下游 6 处有符号比较（`0x0015E1BC`、`0x0015E4AA`、`0x0015EA22`、`0x0015EF48`、`0x001A91C0`、`0x001A995A`）全部判负，直接触发 **`0x2779`（`FULL`）**。
- **D700 v1.02（官方）**：改为 `lsr #0x6, r0`（64 B 单位，有符号上限提升至 128 GiB）并同步调整下游阈值。

### 9.2 最小化钳位修复（已合入 `patch_d300_fat64.py`，v3）
相比改动全部 8 处读取点，本仓库在唯一写入点 `0x00153C94` hook 至代码洞 `0x00590080`（`44 B`）：
- 读取 `mulu` 生成的完整 64 位无符号积 `mdh:mdl`；
- 若 `mdh != 0` 或 `mdl > 0x3FFFFFFF`，将 `*(0x9F5905CC)` 钳位为 **`0x3FFFFFFF`**（`16 GiB - 16 B`）；
- 当剩余空间降到 `< 16 GiB` 后自动恢复精确字节级计数，同时覆盖 **64 GB / 128 GB / 256 GB+** 且不触碰任何读取点。
- 代价：实际剩余空间 `≥ 16 GiB` 时显示值统一封顶为 `16 GiB - 16 B`，因此 32 GB 卡会显示约 16 GiB 可用（不再判负触发 `FULL`，但容量显示被封顶）；这是给 `0x0015EF54` / `0x001A9964` 等下游加法留余量、避免有符号回绕的取舍。已完成全固件穷举上界证明：整份 `B3000112.bin` 仅命中 9 处 `0x9F5905CC` 字面量（1 处写入 `0x0059009E`；5 处非加法比较/减法 `0x0015E1BE`/`0x0015E4AC`/`0x0015EA24`/`0x001A91C2`/`0x0021D804`；3 处加法 `0x0015EF4A`/`0x001A995C`/`0x0021DA12`）。3 处加法均以 32 位 `file_size`（FAT32 上限 `0xFFFFFFFF`）与 2 的幂 `cluster_bytes`（`512 B .. 64 KiB`）计算 `r4 = (cluster_bytes >> 4) * ceil(file_size / cluster_bytes) <= 0x10000000`，因此 `avail + r4 <= 0x3FFFFFFF + 0x10000000 = 0x4FFFFFFF`（有符号余量 `0x30000000` = `12.00 GiB`，无符号余量 `0xB0000000` = `44.00 GiB`），数学上不可能发生 32 位溢出。

### 9.3 最新产物信息
- `B3000111_fat64.bin`（运行 `patch_d300_fat64.py` 于原版 `B3000111.bin` 生成，未入库）：共改动 **`245` B**（`Func A` + `Func B` + `g_free_16b` 钳位 + 2 B CRC）
- 新 CRC-16：**`0x3DA8`**
- 新 SHA-256：`66443c554c33a897192e3558e1991673a8989a05e913093be19d1385ffd44c9f`
- 已通过 `fr_emu` 9 组 `g_free_16b` 用例（0 B 至 256 GB）+ `Func A`/`Func B` 用例 + `frbox` 启动黄金基准（`0x000407D8`，`191,519` 步，0 差异）。
- 全量 246 字节差异审计（8 个区间、CRC-16/XMODEM 复算、Cave A/B/C 静态安全性）见模拟器子模块 `docs/b3000112-diff-audit.md`；自然启动 A/B 与 Cave 命中见 §9.5。

> 注：若不修改固件，因 `0x9F5905CC` 在恰为 `32 GiB` 时已达 `0x80000000`（有符号为负），任何剩余空间 `≥ 32 GiB` 的 FAT32 分区都会持续显示 `FULL`；不刷固件的直接办法是将分区缩至 **`< 32 GiB`**（实测 `≤ 31 GB`）。刷入 v3 补丁后，实际剩余空间 `≥ 16 GiB` 时显示值封顶为 `0x3FFFFFFF`（见 §9.2）；按钳位逻辑推断，32 GiB 卡可不再触发 `FULL`（可用空间显示封顶约 16 GiB，但尚未做 32 GiB 整卡挂载读写或真机刷写验证）。


### 9.4 `B3000112.bin`（改标 `Ver.1.12` 升级版）与跨机型核验
- 已在 D300 v1.11 的 3-patch 版基础上将唯一版本字符串 `foff 0x182C50`（`vaddr 0x1C2C50`）从 `Ver.1.11` 改为 **`Ver.1.12`**，便于机身识别（匹配规则 `B300????.BIN`）。
  - 文件名：`B3000112.bin`（`7,340,032` B，相对原版 `B3000111.bin` 共改动 `246` B）
  - CRC-16（init=0）：**`0xA4A1`**
  - SHA-256：`5fe04aa17f9cdeb3d7510b97b67414ee6f0a8286d39ce6920778b202860e8d61`
- 升级检测链核对（模拟器子模块 `docs/cf-fw-update-chain.md`；`probe_fw_update_inject.py` 9/9 PASS）：根目录按 `B300????.BIN` 匹配，`0x0017B52E → 0x0017B71A` 仅校验文件大小 `0x700000`、`D300FirmwareSignature` 签名与版本串（不做全文件 CRC）；v1.11 宿主对 `B3000112.BIN` 返回 `1` 并读出 `Ver.1.12 `。证据边界：经 `gdbstub` 劫持 `tid=1` 直接调用该函数，未覆盖菜单入口 `0x0021C1F6 → 0x0017A60E` 到实际 Flash 擦写/重启，也未在真机刷写验证。
- 实机确认：原版 D300 v1.11 将分区缩至 `≤ 31 GB` 后彻底消除 `FULL`（32 GiB 数学边界见 §9.1）。
- 跨机型证据边界：
  - **可直接证明（2010 前后样本）**：仅 D700 v1.01（2008/11/14）→ v1.02（2009/12/25，2010-01-06 发布）显示 `lsr #0x4` → `lsr #0x6` 并同步缩放读取端常量。
  - **D3（2008 → 2013 跨度）**：D3 v2.01（`Ver.2.01A`，2008/12/05）为 `#0x4`、v2.03（`Ver.2.03a`，2013/03/13）为 `#0x6`；缺 2010 年 v2.02 样本，无法由二进制直接锁定改动发生在 v2.02 还是 2013 年的 v2.03。
  - **D3X / D300S（仅 2013 终态）**：`BD3X0102.bin` 内嵌 `Ver.1.02a D3X 2013/03/13`（官方 A1.01/B1.02 于 2013-04-02 发布，为 800mm 镜头更新）；`b810_102_.bin` 内嵌 `Ver.1.02 D300S 2013/04/11`（2013-05 发布，同为 800mm 更新）。二者只能确认 2013 终态含该修复，不能证明修复系 2010 年 D3X v1.01 / D300S v1.01 首次引入；2010 年旧包未取得。
  - 因此，“D3X B1.02 / D300S B1.02 是 64 GB 修复版”与事实不符（它们是 2013 年 800mm 更新版并沿用了修复）；“2010-01-06 四机型同步完成同一次修改”属于与官方历史发布记录相符的推断，而非本仓库样本直接证实。详见 `D3_D3X_D300S_64GB_analysis.md` §5/§7/§9。

### 9.5 QEMU fr-softmmu 补测记录（2026-12-20，v3 `B3000112.bin`）
在 WSL Debian 的 `qemu-system-fr`（`-M d300-b -bios B3000112.bin`，SHA-256 `5fe04a...`）上补测：
- 自然启动 10M 步：`PASS: alive=18/29 waiting=17 disp=1133`（SER50 字/事件、DUAL60 初始化/状态均正常）；
- `parity_run.sh`：A/B 两段 35/35 字段一致（43,445 / 191,519 步）；`B3000112.bin` 到同一停机点 `0x407d8` 也是 35/35、191,519 步；
- 菜单 UI VNC 抓帧：默认 playlist 非零像素 136,361、`display_opts` 上下文 191,972，均与基线一致；
- 空间钳位存根（`0x00590080`，`call-on-pc` 从 `0x407DC` 调用）：64 GB / 32 GB / 16 GiB 空卡均输出 `0x3FFFFFFF`，`16 GiB - 1` 输出 `0x3FFFF800`，4 GB 输出 `0x10000000`，0 输出 `0`。
- CF/IDE 模型 v4 端到端（`D300_CF=1` + `D300_CF_IMG` + `D300_CF_RW=1`，5M 步，MBR + FAT32 4 GiB 稀疏镜像，32 KB 簇）：
  - **填充 FAT32 +4,096 假空闲簇对照**：`BPB_FATSz32` 比实际需求多 32 扇区（= 4,096 个全零 FAT 项）。B3000112 统计空闲簇 **131,035**（`0x9F5905CC = 0x0FFED800`）；原版 B3000111 为 **135,131**（`0x107ED800`），恰好多计 **4,096** 个假空闲簇——Func B cave（`0x00590040`）在原版/补丁版间的端到端差异得到复现。
  - **未填充对照（`pad=0`）**：两版均为 131,036（`0x0FFEE000`），一致。
  - **带文件镜像回归**：镜像含 `MISC/AUTPRINT.MRK`（1,024 B）与根目录 `PICCON01.NCP`（638 B）。挂载并写入默认 `NIKON001.DSC` / `DCIM` 后，两文件 SHA-256 前后一致、未被改写；空闲簇 131,032（131,038 − 6 个已用簇），CF 命令计数 48。
- **自然启动端到端（2026-12-21，子模块 `c444e9b`，`probe_natural_fat32.py` 64/64 PASS；`gate_all.sh` 37/37）**：
  - 最小必需开关：`D300_CF=1` + `D300_CF_IMG` + `D300_SER50_IRQ=1` + `D300_DISPATCH=1` + `D300_TIMER_TICK=1 D300_TIMER_MAX=800`（卡状态用模型默认 `0x2C`；`D300_TIMER_MS=2` 仅加速）。关 `D300_DISPATCH` 或 `D300_SER50_IRQ` 均不挂载（0/2 条 ATA）；`0x84A2` 在未挂载时也可为 1，只是卡检测早期标志，挂载完成以 `g_volumes[0].fs=3` + 根目录/FAT/FSInfo 落盘为准。
  - **64 GB 零填充镜像**（`tot_sec=125,056,862`，`BPB_FATSz32=15,263`，32 KB 簇）：`B3000112` 挂载成功，卷表 `fs=3 spc=64 nfats=2 fatsec=15263 fatstart=32 datastart=30558 fatents=1,953,537`；`g_free_16b = 0x3FFFFFFF`（钳位生效）；493 条 ATA 命令，根目录生成 `NIKON001.DSC` / `DCIM`，FAT1/FAT2 簇 3/4 均分配，FSInfo `free=1,953,533, next=5`。同镜像原版 `B3000111` 的 `g_free_16b = 0xEE77E800`（有符号 `-294,131,712`，对应 §9.1 `FULL` 根因），端到端复现。
  - **4 GB 填充镜像**（`BPB_FATSz32=1,056`，多 32 个填充扇区 = 4,096 个假空闲簇）：`B3000112` 为 `0x0FFED800`（131,035 簇），原版 `B3000111` 为 `0x107ED800`（135,131 簇），差 `0x800000` 个 16 B 单位（=128 MiB）；未填充（`0x0FFEE000`，131,036 簇）两版一致。
  - **三段 Cave 自然启动活体命中**（零注入，`D300_CF_RW=1`）：Cave A（FAT16，64 MiB 镜像）tick 120；Cave B（FAT32，64 GB 镜像）tick 104；Cave C（`g_free_16b` 钳位，64 GB 镜像）tick 170。
  - **已初始化卡幂等挂载**（4 GB 镜像预置 `NIKON001.DSC`、`DCIM/100NCD30/DSC_0001.JPG`）：零写命令、目录只读扫描不读文件数据簇、运行前后前 5,000 扇区 SHA-256 一致；`g_free_16b=0x0FFEC800`（已用 5 簇）。
- 限制：子模块固定 `c444e9b`（`gate_all.sh` 37/37、`probe_natural_fat32.py` 64/64）；上述端到端与 Cave 命中仍为 `d300-b` 单 CPU 软件仿真，`D300_TIMER_TICK` 是测试桩（非硬件定时器/PIT 波形模型）、无真实 A 段 CPU 协同，不能替代真实 D300 + 实体 64 GB CF 卡上的插卡挂载、断电/坏扇区/满卡及 8 处读侧 `FULL` UI 路径实测；刷入 `B3000112.bin` 的真机升级流程亦未验证。
